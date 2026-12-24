use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use chrono::Utc;
use object_store::{ObjectStore, path::Path};
use zeroize::Zeroizing;

use crate::{
    Bundle, BundleName, Error, FORMAT, Fingerprint, IdentityEntry, IdentityKey, IdentityStatus,
    Label, PublicKey, RecipientRef, Registry, Result, Revision, RevisionInfo, Scope, Secrets,
    Stream, Witness, crypto,
    log::{Created, RevisionLog},
    model::{self, Kind, Payload},
};

/// How often, and how patiently, to retry after losing a race with another writer.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 12,
            base_delay: Duration::from_millis(50),
            max_delay: Duration::from_secs(2),
        }
    }
}

impl RetryPolicy {
    /// Waits a random time, up to a limit that doubles with each attempt.
    async fn wait(&self, attempt: u32) {
        let limit = self
            .base_delay
            .saturating_mul(1 << attempt.min(16))
            .min(self.max_delay);
        tokio::time::sleep(limit.mul_f64(fastrand::f64())).await;
    }
}

/// What to do when a write would give access to identities that could not read
/// the previous revision.
#[derive(Clone, Debug)]
pub enum NewRecipients {
    /// Fail with [`Error::NewRecipients`].
    Refuse,
    /// Allow only these keys, for example after asking the user.
    Approve(BTreeSet<Fingerprint>),
    AllowAny,
}

impl NewRecipients {
    fn allows(&self, key: &PublicKey) -> bool {
        match self {
            Self::Refuse => false,
            Self::Approve(approved) => approved.contains(&key.fingerprint()),
            Self::AllowAny => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteOutcome {
    /// The current revision after the call.
    pub revision: Revision,
    /// False if there was nothing to change.
    pub changed: bool,
    /// Identities registered during the write that cannot read the bundle yet.
    pub pending_recipients: Vec<Label>,
}

type Recipients = BTreeMap<Label, PublicKey>;

/// A store of secrets, opened with one identity.
pub struct Vault {
    log: RevisionLog,
    key: IdentityKey,
    public: PublicKey,
    retry: RetryPolicy,
}

impl Vault {
    pub fn new(
        store: Arc<dyn ObjectStore>,
        prefix: Path,
        key: IdentityKey,
        witness: Arc<dyn Witness>,
    ) -> Self {
        Self {
            log: RevisionLog::new(store, prefix, witness),
            public: key.public(),
            key,
            retry: RetryPolicy::default(),
        }
    }

    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Creates the registry with this identity as its only member.
    pub async fn init(&self, label: Label) -> Result<Registry> {
        let stream = Stream::Registry;
        if self.log.latest(&stream).await?.is_some() {
            return Err(Error::AlreadyInitialised);
        }
        let now = Utc::now();
        let registry = Registry {
            format: FORMAT,
            kind: Kind::Registry,
            revision: Revision::FIRST,
            updated_at: now,
            updated_by: label.clone(),
            identities: BTreeMap::from([(
                label.clone(),
                IdentityEntry {
                    public_key: self.public.clone(),
                    scope: Scope::All,
                    status: IdentityStatus::Active,
                    added_by: label,
                    added_at: now,
                },
            )]),
        };
        let ciphertext = seal(&registry, [&self.public])?;
        match self
            .log
            .create(&stream, Revision::FIRST, &ciphertext)
            .await?
        {
            Created::Conflict => return Err(Error::AlreadyInitialised),
            Created::Yes => {}
        }
        self.log
            .check_create_is_exclusive(&stream, Revision::FIRST, &ciphertext)
            .await?;
        self.log.accept(&stream, Revision::FIRST, &ciphertext)?;
        Ok(registry)
    }

    pub async fn registry(&self) -> Result<Registry> {
        self.read_latest(&Stream::Registry)
            .await?
            .ok_or(Error::NotInitialised)
    }

    /// The current revision of a bundle, or `None` if it does not exist.
    pub async fn bundle(&self, name: &BundleName) -> Result<Option<Bundle>> {
        self.read_latest(&Stream::Bundle(name.clone())).await
    }

    /// A specific revision of a bundle, which may be an old one.
    pub async fn bundle_at(&self, name: &BundleName, revision: Revision) -> Result<Bundle> {
        let stream = Stream::Bundle(name.clone());
        let bytes = self.log.read(&stream, revision).await?;
        self.open(&stream, revision, &bytes)
    }

    /// The names of all bundles, including those this identity cannot read.
    pub async fn bundle_names(&self) -> Result<Vec<BundleName>> {
        self.log.bundles().await
    }

    /// The revisions of a bundle, oldest first.
    pub async fn revisions(&self, name: &BundleName) -> Result<Vec<RevisionInfo>> {
        self.log.revisions(&Stream::Bundle(name.clone())).await
    }

    /// Changes a bundle, creating it if necessary.
    ///
    /// `change` receives the current secrets. It runs again on newer secrets if
    /// another writer gets there first, so it must not have side effects.
    pub async fn update_bundle<F>(
        &self,
        name: &BundleName,
        new_recipients: &NewRecipients,
        mut change: F,
    ) -> Result<WriteOutcome>
    where
        F: FnMut(&mut Secrets) -> Result<()>,
    {
        let stream = Stream::Bundle(name.clone());
        for attempt in 0..self.retry.attempts {
            // The bundle must be read before the registry. In the other order, a
            // bundle just re-encrypted without a removed identity could be
            // combined with an older registry that still includes it.
            let current = self.bundle(name).await?;
            let registry = self.registry().await?;
            let (author, entry) = registry.find_active(&self.public)?;
            if !entry.scope.includes(name) {
                return Err(Error::OutOfScope(name.clone()));
            }

            let mut secrets = current
                .as_ref()
                .map(|bundle| bundle.secrets.clone())
                .unwrap_or_default();
            change(&mut secrets)?;

            let recipients = registry.recipients_of(name);
            let revision = match &current {
                None => Revision::FIRST,
                Some(bundle) => {
                    let refused: Vec<Label> = recipients
                        .iter()
                        .filter(|(_, key)| {
                            let fingerprint = key.fingerprint();
                            !bundle
                                .recipients
                                .iter()
                                .any(|r| r.fingerprint == fingerprint)
                                && !new_recipients.allows(key)
                        })
                        .map(|(label, _)| label.clone())
                        .collect();
                    if !refused.is_empty() {
                        return Err(Error::NewRecipients(refused));
                    }
                    if bundle.secrets == secrets && bundle.recipients == refs(&recipients) {
                        return Ok(WriteOutcome {
                            revision: bundle.revision,
                            changed: false,
                            pending_recipients: Vec::new(),
                        });
                    }
                    next(&stream, bundle.revision)?
                }
            };

            let bundle = Bundle {
                format: FORMAT,
                kind: Kind::Bundle,
                bundle: name.clone(),
                revision,
                updated_at: Utc::now(),
                updated_by: author.clone(),
                restored_from: None,
                recipients: refs(&recipients),
                secrets,
            };
            if self.write(&bundle, recipients.values()).await? == Created::Yes {
                return self
                    .drop_removed(bundle, recipients, registry.revision)
                    .await
                    .map_err(|(revision, source)| Error::RecipientsUnconfirmed {
                        revision,
                        source: Box::new(source),
                    });
            }
            self.retry.wait(attempt).await;
        }
        Err(Error::TooManyConflicts {
            stream,
            attempts: self.retry.attempts,
        })
    }

    /// Re-encrypts a bundle just written if an identity was removed meanwhile.
    ///
    /// Whoever removed the identity re-encrypts the bundles they can find, but
    /// cannot find a new bundle that was still being written.
    async fn drop_removed(
        &self,
        mut bundle: Bundle,
        mut recipients: Recipients,
        mut checked: Revision,
    ) -> Result<WriteOutcome, (Revision, Error)> {
        loop {
            let written = bundle.revision;
            let fail = |error| (written, error);
            let registry = self.registry().await.map_err(fail)?;
            let current = registry.recipients_of(&bundle.bundle);
            let before = recipients.len();
            recipients.retain(|label, key| current.get(label) == Some(key));

            if registry.revision == checked || recipients.len() == before {
                return Ok(WriteOutcome {
                    revision: written,
                    changed: true,
                    pending_recipients: current
                        .into_keys()
                        .filter(|label| !recipients.contains_key(label))
                        .collect(),
                });
            }

            checked = registry.revision;
            bundle.revision = next(&bundle.stream(), written).map_err(fail)?;
            bundle.updated_at = Utc::now();
            bundle.recipients = refs(&recipients);
            match self.write(&bundle, recipients.values()).await {
                Ok(Created::Yes) => {}
                // Someone built on our revision. They read the registry after
                // reading it, and make this same check themselves.
                Ok(Created::Conflict) => {
                    return Ok(WriteOutcome {
                        revision: written,
                        changed: true,
                        pending_recipients: Vec::new(),
                    });
                }
                Err(error) => return Err((written, error)),
            }
        }
    }

    /// Changes the registry and encrypts it to every active identity.
    ///
    /// This does not re-encrypt any bundles. As with [`Self::update_bundle`],
    /// `change` may run more than once.
    pub async fn update_registry<F>(&self, mut change: F) -> Result<Registry>
    where
        F: FnMut(&mut BTreeMap<Label, IdentityEntry>) -> Result<()>,
    {
        let stream = Stream::Registry;
        for attempt in 0..self.retry.attempts {
            let current = self.registry().await?;
            let author = current.find_active(&self.public)?.0.clone();
            let mut identities = current.identities.clone();
            change(&mut identities)?;
            if identities == current.identities {
                return Ok(current);
            }
            let registry = Registry {
                format: FORMAT,
                kind: Kind::Registry,
                revision: next(&stream, current.revision)?,
                updated_at: Utc::now(),
                updated_by: author,
                identities,
            };
            registry
                .check()
                .and_then(|()| registry.check_follows(&current.identities))
                .map_err(Error::InvalidRegistryChange)?;
            let recipients = registry.active().map(|(_, entry)| &entry.public_key);
            if self.write(&registry, recipients).await? == Created::Yes {
                return Ok(registry);
            }
            self.retry.wait(attempt).await;
        }
        Err(Error::TooManyConflicts {
            stream,
            attempts: self.retry.attempts,
        })
    }

    async fn read_latest<T: Payload>(&self, stream: &Stream) -> Result<Option<T>> {
        let Some(revision) = self.log.latest(stream).await? else {
            return Ok(None);
        };
        let bytes = self.log.read(stream, revision).await?;
        let payload = self.open(stream, revision, &bytes)?;
        self.log.accept(stream, revision, &bytes)?;
        Ok(Some(payload))
    }

    async fn write<'a, T: Payload>(
        &self,
        payload: &T,
        recipients: impl IntoIterator<Item = &'a PublicKey>,
    ) -> Result<Created> {
        let (stream, revision) = (payload.stream(), payload.revision());
        let ciphertext = seal(payload, recipients)?;
        let created = self.log.create(&stream, revision, &ciphertext).await?;
        if created == Created::Yes {
            self.log.accept(&stream, revision, &ciphertext)?;
        }
        Ok(created)
    }

    fn open<T: Payload>(&self, stream: &Stream, revision: Revision, bytes: &[u8]) -> Result<T> {
        let json = crypto::decrypt(&self.key, bytes).map_err(|error| match error {
            age::DecryptError::NoMatchingKeys => Error::NotARecipient {
                stream: stream.clone(),
                revision,
            },
            other => Error::Corrupt {
                stream: stream.clone(),
                revision,
                reason: other.to_string(),
            },
        })?;
        model::parse(stream, revision, &json)
    }
}

fn seal<'a, T: Payload>(
    payload: &T,
    recipients: impl IntoIterator<Item = &'a PublicKey>,
) -> Result<Bytes> {
    let mut json = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *json, payload).map_err(|e| age::EncryptError::Io(e.into()))?;
    Ok(crypto::encrypt(recipients, &json)?.into())
}

fn next(stream: &Stream, revision: Revision) -> Result<Revision> {
    revision
        .next()
        .ok_or_else(|| Error::RevisionsExhausted(stream.clone()))
}

fn refs(recipients: &Recipients) -> BTreeSet<RecipientRef> {
    recipients
        .iter()
        .map(|(label, key)| RecipientRef {
            label: label.clone(),
            fingerprint: key.fingerprint(),
        })
        .collect()
}
