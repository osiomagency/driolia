use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, key::safe_rng};

pub struct KeyPair {
    /// In the OpenSSH format.
    pub private_key: String,
    /// One `authorized_keys` line, commented "driolia-panel".
    pub public_key: String,
}

/// A new Ed25519 key pair.
pub fn generate_key_pair() -> laravel::Result<KeyPair> {
    let mut key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)?;
    key.set_comment("driolia-panel");

    Ok(KeyPair {
        private_key: key.to_openssh(LineEnding::LF)?.to_string(),
        public_key: key.public_key().to_openssh()?,
    })
}
