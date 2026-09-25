//! arf-interop's W3C VC oracle: Spruce ssi judges a credential it did not produce, resolving the
//! issuer's did:web through its own resolver. One credential path as the argument; one JSON verdict
//! on stdout. Exit 0 is acceptance, 1 a reasoned refusal, 2 the harness failing.
use ssi::claims::VerificationParameters;
use ssi::dids::{AnyDidMethod, DIDResolver};

const LIBRARY: &str = "ssi 0.16.0";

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
    let params = VerificationParameters::from_resolver(AnyDidMethod::default().into_vm_resolver());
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
