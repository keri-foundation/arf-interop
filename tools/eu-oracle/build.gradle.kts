import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.4.10"
    kotlin("plugin.serialization") version "2.4.10"
    // The CLI is the whole point: a Python test suite has to be able to execute this, so
    // `./gradlew installDist` produces build/install/eu-oracle/bin/eu-oracle with its dependencies
    // beside it. Same seam bakobo/mdoc-interop uses (@ue3o4e there) -- a seam nobody can execute
    // is not a seam.
    application
}

group = "com.bakobo"
version = "0.0.0"

kotlin {
    jvmToolchain(25)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_25)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    // The Commission's own SD-JWT VC library. Pinned rather than ranged: this is an oracle, and an
    // oracle that silently changes its mind between runs is not one. Bumping the pin is a
    // deliberate act that should be accompanied by a fresh attestation.
    implementation("eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt:0.20.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    // Not optional, despite reading like it. The EU library's x5c path calls Nimbus's
    // JWK.parse(X509Certificate), which reaches for org.bouncycastle.cert.jcajce -- a dependency
    // Nimbus declares optional and the EU library does not pull in. Without this line the harness
    // dies with NoClassDefFoundError the moment a token carrying x5c arrives, which is the only
    // kind of token this repo mints. Found the hard way; see the README.
    implementation("org.bouncycastle:bcpkix-jdk18on:1.85")
}

application {
    mainClass.set("com.bakobo.arfinterop.oracle.MainKt")
    applicationName = "eu-oracle"
}
