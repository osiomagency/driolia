//! The key each agent proves its identity with. The panel only keeps its hash.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::models::ServerAgent;

const PREFIX: &str = "driolia-agent-";
const SECRET_LENGTH: usize = 64;

/// A new key for this agent and the hash to store. The id tells which hash to compare it with.
pub fn generate(agent_id: i64) -> (String, String) {
    let key = format!("{PREFIX}{agent_id}-{}", laravel::str::random(SECRET_LENGTH));
    let hash = hash(&key);

    (key, hash)
}

/// The agent this key belongs to. Nothing tells an unknown agent from a wrong key.
pub async fn owner(key: &str) -> laravel::Result<Option<ServerAgent>> {
    let id = key
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.split_once('-'))
        .filter(|(_, secret)| secret.len() == SECRET_LENGTH)
        .and_then(|(id, _)| id.parse::<i64>().ok());
    let Some(id) = id else {
        return Ok(None);
    };
    let agent = ServerAgent::find(id).await?;
    let expected = agent.as_ref().and_then(|agent| agent.key_hash.as_deref());
    let is_right: bool = hash(key)
        .as_bytes()
        .ct_eq(expected.unwrap_or_default().as_bytes())
        .into();

    Ok(agent.filter(|_| is_right))
}

/// The keys are long and random: unlike a password, they need no slow hash.
fn hash(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_long_different_and_hashed_with_sha_256() {
        let (key, stored) = generate(7);

        assert!(key.starts_with("driolia-agent-7-"));
        assert_eq!(key.len(), "driolia-agent-7-".len() + 64);
        assert_ne!(key, generate(7).0);
        assert_eq!(stored, hash(&key));
        assert_eq!(
            hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
