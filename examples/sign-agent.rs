//! Sign the files of the agent, for the servers that only send metrics: `cargo run --example sign-agent -- <key.pem>`.
//!
//! To run after every change of these files or of the probes, once `VERSION` is raised in
//! `src/services/agent/files.rs`. The key stays out of the repository.

use std::path::Path;

use app::services::agent::{RELEASE_KEY, VERSION, release};
use base64::prelude::*;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("Which key? sign-agent <key.pem>")?;
    let key = SigningKey::from_pkcs8_pem(&std::fs::read_to_string(path)?)?;
    let release = release();
    let signature: Signature = key.sign(release.as_bytes());

    VerifyingKey::from_public_key_pem(RELEASE_KEY)?
        .verify(release.as_bytes(), &signature)
        .map_err(|_| "This key does not go with src/services/agent/release.pem")?;

    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services/agent/release.sig");
    std::fs::write(target, format!("{}\n", BASE64_STANDARD.encode(signature.to_der())))?;
    println!("Version {VERSION} of the agent is signed.");

    Ok(())
}
