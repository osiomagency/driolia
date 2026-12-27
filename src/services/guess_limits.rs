//! Slows down whoever guesses passwords or codes over hours. After the first tries each new one takes minutes,
//! then most of an hour. A browser the account knows has a count of its own, so that nobody can lock its owner out
//! by failing on purpose.

use laravel::cache;
use laravel::rate_limit::{self, Limit};
use laravel::time::ToSpan;
use sha2::{Digest, Sha256};

use crate::models::KnownDevice;

/// Tries for one account, or for one device it knows. After 10 the next comes 6 minutes later, after 30 in a day
/// 48 minutes later.
const PER_ACCOUNT: [Limit; 2] = [Limit::per_hour(10), Limit::per_day(30)];
/// Several people may share an address.
const PER_ORIGIN: [Limit; 2] = [Limit::per_hour(20), Limit::per_day(60)];

/// Part of every key: changing it forgets every count at once.
const GENERATION: &str = "access:guess-generation";

/// What is being guessed.
pub struct Guess<'a> {
    /// The address given for the account, or its id: the same treatment whether it exists or not.
    pub account: &'a str,
    pub network: &'a str,
    /// The device, when the account knows it.
    pub device: Option<&'a KnownDevice>,
}

impl Guess<'_> {
    /// Count a try. Fails with the number of minutes to wait, and then does not count it.
    pub async fn count(&self) -> laravel::Result<Result<(), i64>> {
        let account = self.account_key().await?;
        let mut limits = vec![(account, PER_ACCOUNT)];

        if self.device.is_none() {
            limits.insert(0, (key(&format!("origin:{}", self.network)).await?, PER_ORIGIN));
        }

        for (key, [hourly, daily]) in limits {
            for (name, limit) in [("hour", hourly), ("day", daily)] {
                if let Err(refusal) = rate_limit::attempt(&format!("{key}:{name}"), limit).await? {
                    return Ok(Err(refusal.retry_after().as_secs().div_ceil(60).max(1).try_into()?));
                }
            }
        }

        Ok(Ok(()))
    }

    /// Forget the tries for the account once somebody proved who they are. Those of the address stay: signing in to
    /// one's own account must not give more tries on the others.
    pub async fn forget(&self) -> laravel::Result<()> {
        let key = self.account_key().await?;

        rate_limit::clear(&format!("{key}:hour")).await?;
        rate_limit::clear(&format!("{key}:day")).await
    }

    async fn account_key(&self) -> laravel::Result<String> {
        match self.device {
            Some(device) => key(&format!("device:{}", device.id)).await,
            None => key(&format!("account:{}", self.account)).await,
        }
    }
}

/// Forget every count, from the machine of the panel.
pub async fn forget_all() -> laravel::Result<()> {
    cache::put(GENERATION, laravel::str::random(8), 2.days()).await
}

/// Hashed: the addresses that strangers type have no place in the cache.
async fn key(subject: &str) -> laravel::Result<String> {
    let generation: String = cache::get(GENERATION).await?.unwrap_or_default();
    let digest = Sha256::digest(format!("{generation}:{subject}").as_bytes());
    let digest: String = digest.iter().take(16).map(|byte| format!("{byte:02x}")).collect();

    Ok(format!("guess:{digest}"))
}
