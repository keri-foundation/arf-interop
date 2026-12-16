//! arf-interop's W3C VC oracle: Spruce ssi judges a credential it did not produce, resolving the
//! issuer's did:web through its own resolver. One credential path as the argument; one JSON verdict
//! on stdout. Exit 0 is acceptance, 1 a reasoned refusal, 2 the harness failing.
use ssi::claims::VerificationParameters;
use ssi::dids::{AnyDidMethod, DIDResolver};

const LIBRARY: &str = "ssi 0.16.0";

/// The SEDI context is not yet published at its URL (arf-interop @79jk0f9c), so the oracle is built
/// with the vendored file, as a relying party following our documentation would be. ssi's static
/// loader still serves credentials-v2.
const SEDI_CONTEXT_URL: &str = "https://trust.bakobo.com/demo/contexts/sedi-core-derived-v1.jsonld";
const SEDI_CONTEXT: &str =
    include_str!("../../../src/arf_interop/contexts/sedi-core-derived-v1.jsonld");

#[tokio::main]
async fn main() {
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => fail("usage: w3c-oracle-ssi <credential.json>"),
    };
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fail(&format!("read: {e}")));
    let decoded: Result<
        ssi::claims::data_integrity::DataIntegrity<ssi::claims::vc::v2::JsonCredential,
                                                   ssi::claims::data_integrity::AnySuite>, _,
    > = ssi::claims::data_integrity::from_json_str(&text);
    let credential = match decoded {
        Ok(credential) => credential,
        Err(e) => refuse(&format!("decode: {e}")),
    };
    let loader = ssi::json_ld::ContextLoader::default()
        .with_context_map_from(
            [(SEDI_CONTEXT_URL.to_string(), SEDI_CONTEXT.to_string())].into_iter().collect())
        .unwrap_or_else(|e| fail(&format!("context: {e}")));
    let params = VerificationParameters::from_resolver(AnyDidMethod::default().into_vm_resolver())
        .with_json_ld_loader(loader);
    match credential.verify(&params).await {
        Ok(Ok(())) => {
            println!("{}", serde_json::json!({"accepted": true, "library": LIBRARY}));
            std::process::exit(0)
        }
        Ok(Err(invalid)) => refuse(&invalid.to_string()),
        Err(e) => refuse(&e.to_string()),
    }
}

fn refuse(reason: &str) -> ! {
    println!("{}", serde_json::json!({"accepted": false, "library": LIBRARY, "error": reason}));
    std::process::exit(1)
}

fn fail(reason: &str) -> ! {
    eprintln!("the oracle harness failed before reaching a verdict: {reason}");
    std::process::exit(2)
}
