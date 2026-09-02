/*
 * The outbound oracle for arf-interop (this.i @ecnja3ub).
 *
 * Reads one verification job as JSON on stdin, puts the token to the Commission's own SD-JWT VC
 * library, and writes the verdict as JSON on stdout.
 *
 * Exit codes are three rather than two, on purpose:
 *
 *   0  the EU library accepted the token
 *   1  the EU library refused it, with a reason
 *   2  this harness failed and produced no judgement at all
 *
 * An oracle that collapses 1 and 2 will eventually report its own breakage as a refusal, which is
 * the one failure that would quietly turn this whole exercise into theatre.
 */
package com.bakobo.arfinterop.oracle

import eu.europa.ec.eudi.sdjwt.DefaultSdJwtOps
import eu.europa.ec.eudi.sdjwt.SdJwtVcVerifier
import eu.europa.ec.eudi.sdjwt.vc.IssuerVerificationMethod
import eu.europa.ec.eudi.sdjwt.vc.TypeMetadataPolicy
import eu.europa.ec.eudi.sdjwt.vc.X509CertificateTrust
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayInputStream
import java.net.URI
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate

private const val LIBRARY = "eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt:0.20.1"

@Serializable
private data class Job(
    val token: String,
    val anchors: List<String>,
    val expectedIssuer: String,
)

private val json = Json { prettyPrint = false }

/**
 * Decode a hex-encoded DER certificate.
 *
 * Hex rather than base64 because the job is hand-assembled by a Python test and hex has exactly
 * one spelling -- no padding, no url-safe variant, nothing to get subtly wrong at a boundary whose
 * whole purpose is to be unambiguous.
 */
private fun certificateFrom(hex: String): X509Certificate {
    val der = ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    val factory = CertificateFactory.getInstance("X.509")
    return factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
}

/**
 * Every subjectAltName on a certificate that could name an issuer, as strings.
 *
 * The JDK hands back `List<List<*>>` where element 0 is a tag -- 2 is dNSName, 6 is
 * uniformResourceIdentifier -- and element 1 is the value. Only those two are collected, because
 * they are the two the EU library's own KDoc names.
 */
private fun issuerNames(certificate: X509Certificate): List<String> =
    (certificate.subjectAlternativeNames ?: emptyList())
        .mapNotNull { entry ->
            val tag = entry.getOrNull(0) as? Int
            val value = entry.getOrNull(1) as? String
            if (value != null && (tag == 2 || tag == 6)) value else null
        }

/**
 * Does this certificate assert the identity the token claims in `iss`?
 *
 * A SAN URI must equal `iss` outright. A SAN dNSName is compared against the host of `iss`, since
 * a DNS name cannot carry a scheme. This is the check the EU library's KDoc describes at
 * NimbusSdJwtVcVerifierFactory.kt:119 and does not implement -- X509CertificateTrust is a
 * caller-supplied predicate and the library ships no implementation of it but `None`, which
 * refuses everything. Implemented here so the oracle is judging the binding rather than assuming
 * it.
 */
private fun assertsIssuer(certificate: X509Certificate, iss: String): Boolean {
    val names = issuerNames(certificate)
    if (iss in names) return true
    val host = runCatching { URI(iss).host }.getOrNull() ?: return false
    return host in names
}

/**
 * PKIX path validation by the JDK, plus the SAN binding.
 *
 * This is the half of the oracle that is deliberately not the EU library's: it delegates trust
 * entirely, so handing it a predicate that returned true would leave our own chain construction
 * unjudged by anything foreign. `CertPathValidator` is an independent RFC 5280 implementation, and
 * it is the reason a malformed chain fails here rather than being waved through.
 *
 * Revocation is off. It is checked thoroughly on the inbound path by arf-interop itself, and an
 * oracle that reached the network would stop being reproducible.
 */
private fun jdkPkixTrust(
    anchors: List<X509Certificate>,
    expectedIssuer: String,
    refusal: (String) -> Unit,
): X509CertificateTrust<List<X509Certificate>> =
    X509CertificateTrust { chain, claimSet ->
        val iss = claimSet["iss"]?.jsonPrimitive?.contentOrNull
        when {
            chain.isEmpty() -> {
                refusal("the x5c header carried no certificates")
                false
            }
            iss == null -> {
                refusal("the token carries no iss claim, so nothing can be bound to the certificate")
                false
            }
            iss != expectedIssuer -> {
                refusal("iss was $iss, and the job expected $expectedIssuer")
                false
            }
            !assertsIssuer(chain.first(), iss) -> {
                refusal(
                    "the leaf certificate asserts ${issuerNames(chain.first())}, none of which is $iss"
                )
                false
            }
            else -> {
                // PKIXParameters wants the anchor OUTSIDE the path, so any chain element that is
                // itself an anchor is dropped. Sending [leaf, anchor] with the anchor also
                // supplied as a TrustAnchor is rejected by the JDK as a malformed path, which
                // would look exactly like a chain failure and mean something else entirely.
                val path = chain.filterNot { candidate -> anchors.any { it == candidate } }
                runCatching {
                    val parameters = PKIXParameters(anchors.map { TrustAnchor(it, null) }.toSet())
                    parameters.isRevocationEnabled = false
                    CertPathValidator.getInstance("PKIX").validate(
                        CertificateFactory.getInstance("X.509").generateCertPath(path),
                        parameters,
                    )
                }.fold(
                    onSuccess = { true },
                    onFailure = { failure ->
                        refusal("the JDK refused the chain: ${failure.message}")
                        false
                    },
                )
            }
        }
    }

private fun report(accepted: Boolean, body: JsonObject): Nothing {
    println(json.encodeToString(JsonObject.serializer(), body))
    kotlin.system.exitProcess(if (accepted) 0 else 1)
}

fun main() {
    // Anything that escapes must be exit 2, never the JVM's default of 1 -- which this contract
    // reserves for "the EU library refused it". Learned by getting it wrong: a missing
    // BouncyCastle class on the x5c path exited 1 with an empty stdout, and the Python side read
    // a harness crash as a reasoned refusal, which is precisely the confusion three exit codes
    // exist to prevent.
    try {
        judge()
    } catch (failure: Throwable) {
        System.err.println("the oracle harness failed before reaching a verdict: $failure")
        failure.printStackTrace()
        kotlin.system.exitProcess(2)
    }
}

private fun judge() {
    val raw = System.`in`.readBytes().decodeToString()

    val job = runCatching { json.decodeFromString(Job.serializer(), raw) }.getOrElse {
        System.err.println("could not read the job from stdin: ${it.message}")
        kotlin.system.exitProcess(2)
    }
    val anchors = runCatching { job.anchors.map(::certificateFrom) }.getOrElse {
        System.err.println("could not decode the supplied anchors: ${it.message}")
        kotlin.system.exitProcess(2)
    }

    // Why a var: the trust predicate returns a bare Boolean, so the reason it said no would
    // otherwise be lost and every chain failure would surface as the library's generic
    // "untrusted issuer certificate". The reason is the most useful thing an oracle produces.
    var refusedBecause: String? = null

    val verifier = with(DefaultSdJwtOps) {
        SdJwtVcVerifier(
            IssuerVerificationMethod.usingX5c(
                jdkPkixTrust(anchors, job.expectedIssuer) { refusedBecause = it }
            ),
            TypeMetadataPolicy.NotUsed,
            null,
        )
    }

    val outcome = runBlocking { verifier.verify(job.token) }

    outcome.fold(
        onSuccess = { sdJwt ->
            val claims = with(DefaultSdJwtOps) { sdJwt.recreateClaimsAndDisclosuresPerClaim().first }
            report(
                true,
                buildJsonObject {
                    put("accepted", JsonPrimitive(true))
                    put("claims", claims)
                    put("library", JsonPrimitive(LIBRARY))
                    put(
                        "checks",
                        buildJsonArray {
                            add(JsonPrimitive("eu-library:framing"))
                            add(JsonPrimitive("eu-library:typ-dc+sd-jwt"))
                            add(JsonPrimitive("eu-library:disclosure-digests"))
                            add(JsonPrimitive("eu-library:issuer-signature-from-x5c-leaf"))
                            add(JsonPrimitive("jdk:pkix-path-validation"))
                            add(JsonPrimitive("jdk:san-bound-to-iss"))
                        },
                    )
                },
            )
        },
        onFailure = { failure ->
            report(
                false,
                buildJsonObject {
                    put("accepted", JsonPrimitive(false))
                    put(
                        "error",
                        JsonPrimitive(refusedBecause ?: (failure.message ?: failure.toString())),
                    )
                    put("library", JsonPrimitive(LIBRARY))
                },
            )
        },
    )
}
