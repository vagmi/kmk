//! Encrypted, revisioned secret bundles on object storage.
//!
//! Secrets are grouped into bundles. Every change to a bundle, or to the
//! registry of identities, is a new numbered object that is created only if it
//! does not already exist. That one primitive provides history, conflict
//! detection and safe concurrent writes without bucket versioning or locks.
//!
//! Every revision is signed inside its encryption. The registry says who may
//! sign what, and each registry revision is vouched for by the one before it.
//!
//! [`Vault`] is the entry point.

mod anchor;
mod aws;
mod backend;
mod cache;
mod crypto;
mod error;
#[cfg(test)]
mod forgery;
mod log;
mod model;
mod name;
mod revision;
mod secret;
mod vault;
mod witness;

pub use age::secrecy;
pub use anchor::Anchor;
pub use backend::StoreUrl;
pub use crypto::{Fingerprint, IdentityKey, PublicIdentity, PublicKey, VerifyingKey};
pub use error::{Error, Result};
pub use log::RevisionInfo;
pub use model::{
    Bundle, Drift, FORMAT, IdentityEntry, IdentityStatus, RecipientRef, Registry, Scope, Secrets,
};
pub use name::{BundleName, KeyName, Label};
pub use revision::{Revision, Stream};
pub use secret::{MAX_SECRET_BYTES, SecretValue};
pub use vault::{NewRecipients, RetryPolicy, Vault, WriteOutcome};
pub use witness::{FileWitness, MemoryWitness, Seen, Witness};
