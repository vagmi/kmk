use object_store::client::{HttpError, HttpErrorKind};

use crate::{BundleName, KeyName, Label, Revision, Stream, aws::CredentialsError};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid {kind} name {value:?}: expected {expected}")]
    InvalidName {
        kind: &'static str,
        value: String,
        expected: &'static str,
    },
    #[error("invalid scope: expected * or bundle names separated by commas")]
    InvalidScope,
    #[error("invalid store URL {url:?}: {reason}")]
    InvalidStoreUrl { url: String, reason: &'static str },
    #[error("invalid revision {0}")]
    InvalidRevision(String),
    #[error("{0} has no revisions left")]
    RevisionsExhausted(Stream),
    #[error("a secret must be between 1 and {max} bytes, got {actual}", max = crate::MAX_SECRET_BYTES)]
    SecretSize { actual: usize },
    #[error("invalid key: {0}")]
    InvalidKey(&'static str),

    #[error("the store has no registry; it has not been initialised")]
    NotInitialised,
    #[error(
        "this machine does not know which registry to trust; it needs the code from an existing identity"
    )]
    NotTrusted,
    #[error("the trust code does not match this store")]
    AnchorMismatch,
    #[error("this machine already trusts a different registry revision")]
    AlreadyTrusted,
    #[error("expected a trust code, such as 7-3f2a9c... with 32 characters after the dash")]
    InvalidAnchor,
    #[error("the store already has a registry")]
    AlreadyInitialised,
    #[error("the store does not support create-if-absent, which kamukkam requires")]
    CreateIfAbsentUnsupported,
    #[error("bundle {0} does not exist")]
    BundleNotFound(BundleName),
    #[error("{stream} has no revision {revision}")]
    RevisionNotFound { stream: Stream, revision: Revision },
    #[error("bundle {bundle} has no key {key}")]
    KeyNotFound { bundle: BundleName, key: KeyName },

    #[error("this identity is not active in the registry")]
    NotActive,
    #[error("bundle {0} is outside this identity's scope")]
    OutOfScope(BundleName),
    #[error("this identity cannot decrypt {stream} revision {revision}")]
    NotARecipient { stream: Stream, revision: Revision },
    #[error("this write would give new identities access: {}", join(.0))]
    NewRecipients(Vec<Label>),
    #[error("identity {0} does not exist")]
    IdentityNotFound(Label),
    /// This machine trusted the store as a member, and no longer is one.
    #[error("this identity no longer has access to the store; it was probably removed")]
    Removed,
    #[error("this change is not allowed: {0}")]
    InvalidRegistryChange(String),

    /// The store offers something older than this machine has already seen.
    #[error("{stream} went backwards: revision {seen} was seen before, but the store now has {}",
        found.map_or("none".to_owned(), |r| r.to_string()))]
    WentBackwards {
        stream: Stream,
        seen: Revision,
        found: Option<Revision>,
    },
    /// A revision this machine has already seen now has different content.
    #[error("{stream} revision {revision} has changed since it was last seen")]
    ContentChanged { stream: Stream, revision: Revision },
    /// Written by someone who was not allowed to write it.
    #[error("{stream} revision {revision} is not trusted: {reason}")]
    Untrusted {
        stream: Stream,
        revision: Revision,
        reason: String,
    },
    /// The decrypted payload belongs at a different path.
    #[error("{stream} revision {revision} contains a different object: {found}")]
    Misplaced {
        stream: Stream,
        revision: Revision,
        found: String,
    },
    #[error("{stream} revision {revision} uses unsupported format {format}")]
    UnsupportedFormat {
        stream: Stream,
        revision: Revision,
        format: u32,
    },
    #[error("{stream} revision {revision} is not valid: {reason}")]
    Corrupt {
        stream: Stream,
        revision: Revision,
        reason: String,
    },
    #[error("object is too large: {actual} bytes, the limit is {max}")]
    TooLarge { actual: u64, max: u64 },

    #[error("gave up on {stream} after {attempts} attempts because of concurrent writes")]
    TooManyConflicts { stream: Stream, attempts: u32 },
    /// The change was saved, but checking for removed identities did not finish.
    #[error(
        "saved as revision {revision}, but could not confirm that its recipients are current: {source}"
    )]
    RecipientsUnconfirmed {
        revision: Revision,
        source: Box<Error>,
    },

    #[error("the system could not provide random numbers: {0}")]
    Random(getrandom::Error),
    #[error("encryption failed: {0}")]
    Encrypt(#[from] age::EncryptError),
    #[error("object store: {0}")]
    Store(#[from] object_store::Error),
    #[error("local record of seen revisions: {0}")]
    Witness(#[from] std::io::Error),
}

impl Error {
    /// Whether the store could not be reached, or was not working. False if it
    /// answered and refused, or if what it returned was wrong.
    pub fn is_unreachable(&self) -> bool {
        let Self::Store(error) = self else {
            return false;
        };
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(error) = cause {
            if let Some(error) = error.downcast_ref::<CredentialsError>() {
                return matches!(error, CredentialsError::Unreachable(_));
            }
            if let Some(error) = error.downcast_ref::<HttpError>() {
                return matches!(
                    error.kind(),
                    HttpErrorKind::Connect
                        | HttpErrorKind::Request
                        | HttpErrorKind::Timeout
                        | HttpErrorKind::Interrupted
                );
            }
            // The type that holds the status is private.
            if error.source().is_none() && error.to_string().contains("non-2xx status code: 5") {
                return true;
            }
            cause = error.source();
        }
        false
    }
}

fn join(labels: &[Label]) -> String {
    let labels: Vec<&str> = labels.iter().map(Label::as_str).collect();
    labels.join(", ")
}
