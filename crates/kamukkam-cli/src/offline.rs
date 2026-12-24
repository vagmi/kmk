//! Carrying on with saved copies while the store cannot be reached.

use std::time::Duration;

use anyhow::Result;
use kamukkam_core::{Bundle, BundleName, Error, Vault};

use crate::message;

/// How long to wait for the store when there is a saved copy to use instead.
pub const PATIENCE: Duration = Duration::from_secs(5);

pub enum Attempt<T> {
    Done(T),
    /// The store did not answer, for this reason. A refusal is an error instead.
    Unreachable(String),
}

pub async fn attempt<T>(
    work: impl Future<Output = kamukkam_core::Result<T>>,
    limit: Duration,
) -> Result<Attempt<T>> {
    match tokio::time::timeout(limit, work).await {
        Err(_) => Ok(Attempt::Unreachable("object store: no answer".to_owned())),
        Ok(Err(error)) if error.is_unreachable() => {
            Ok(Attempt::Unreachable(message::describe(&error.into())))
        }
        Ok(result) => Ok(Attempt::Done(result?)),
    }
}

/// The newest revision of a bundle, which must exist.
pub async fn bundle(vault: &Vault, name: &BundleName, limit: Duration) -> Result<Attempt<Bundle>> {
    let work = async {
        let bundle = vault.bundle(name).await?;
        bundle.ok_or_else(|| Error::BundleNotFound(name.clone()))
    };
    attempt(work, limit).await
}

pub fn warn(saved: &Bundle, reason: &str) {
    eprintln!("warning: {reason}");
    eprintln!(
        "warning: using the saved copy of {}, revision {} from {}",
        saved.bundle,
        saved.revision,
        saved.updated_at.format("%Y-%m-%d %H:%M UTC")
    );
}
