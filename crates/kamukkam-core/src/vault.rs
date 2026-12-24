use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use chrono::Utc;
use object_store::{ObjectStore, path::Path};

use crate::{
    Anchor, Bundle, BundleName, Error, FORMAT, Fingerprint, IdentityEntry, IdentityKey,
    IdentityStatus, Label, PublicIdentity, RecipientRef, Registry, Result, Revision, RevisionInfo,
    Scope, Secrets, Seen, Stream, Witness,
    cache::Cache,
    crypto,
    log::{Created, RevisionLog},
    model::{self, Kind, Payload, Signed, StoreId},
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
    fn allows(&self, key: &PublicIdentity) -> bool {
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

type Recipients = BTreeMap<Label, PublicIdentity>;

/// A bundle revision about to be written.
struct Draft<'a> {
    name: &'a BundleName,
    secrets: Secrets,
    restored_from: Option<Revision>,
    /// The revision this one replaces.
    newest: Option<Revision>,
    /// Who can already read the bundle. Anyone else needs approval.
    readers: Option<&'a BTreeSet<RecipientRef>>,
}

/// A store of secrets, opened with one identity.
pub struct Vault {
    log: RevisionLog,
    key: IdentityKey,
    public: PublicIdentity,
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

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// Keeps copies of the newest encrypted objects in a directory. They save
    /// requests, and make [`Self::cached_bundle`] possible.
    pub fn with_cache(mut self, directory: impl Into<PathBuf>) -> Self {
        self.log.set_cache(Cache::new(directory.into()));
        self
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
            store: StoreId::random()?,
            revision: Revision::FIRST,
            updated_at: now,
            updated_by: label.clone(),
            identities: BTreeMap::from([(
                label.clone(),
                IdentityEntry {
                    public_key: self.public.encryption.clone(),
                    signing_key: self.public.signing,
                    scope: Scope::All,
                    status: IdentityStatus::Active,
                    added_by: label,
                    added_at: now,
                    signed_until: BTreeMap::new(),
                },
            )]),
        };
        let ciphertext = seal(&registry, &self.key, [&self.public])?;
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

    /// Starts trusting a store, on a machine that has not used it before.
    ///
    /// The identity must already be in the registry revision the anchor names.
    pub async fn trust(&self, anchor: &Anchor) -> Result<Registry> {
        let stream = Stream::Registry;
        if let Some(seen) = self.log.seen(&stream)? {
            if !anchor.matches(&seen) {
                return Err(Error::AlreadyTrusted);
            }
            return self.registry().await;
        }
        let bytes = match self.log.read(&stream, anchor.revision()).await {
            // A code for another store can name a revision this one never had.
            Err(Error::RevisionNotFound { .. }) => return Err(Error::AnchorMismatch),
            result => result?,
        };
        let found = Seen {
            revision: anchor.revision(),
            hash: crypto::sha256(&bytes),
        };
        if !anchor.matches(&found) {
            return Err(Error::AnchorMismatch);
        }
        self.open::<Registry>(&stream, found.revision, &bytes)?;
        self.log.accept(&stream, found.revision, &bytes)?;
        self.registry().await
    }

    /// The registry revision this machine currently trusts, for passing to a new
    /// machine whose identity is already in it.
    pub fn anchor(&self) -> Result<Anchor> {
        self.log
            .seen(&Stream::Registry)?
            .map(|seen| Anchor::new(&seen))
            .ok_or(Error::NotTrusted)
    }

    /// The current registry.
    ///
    /// Starts from the last revision this machine accepted, and checks that each
    /// one since was signed by someone the previous one allowed to make it.
    pub async fn registry(&self) -> Result<Registry> {
        let stream = Stream::Registry;
        let Some(seen) = self.log.seen(&stream)? else {
            return Err(match self.log.latest(&stream).await? {
                Some(_) => Error::NotTrusted,
                None => Error::NotInitialised,
            });
        };
        let latest = self
            .log
            .latest(&stream)
            .await?
            .ok_or(Error::NotInitialised)?;

        let bytes = self.log.read(&stream, seen.revision).await?;
        if crypto::sha256(&bytes) != seen.hash {
            return Err(Error::ContentChanged {
                stream,
                revision: seen.revision,
            });
        }
        let mut registry: Registry = self.open(&stream, seen.revision, &bytes)?.payload;

        while registry.revision < latest {
            let revision = next(&stream, registry.revision)?;
            let bytes = self.log.read(&stream, revision).await?;
            let signed: Signed<Registry> =
                self.open(&stream, revision, &bytes)
                    .map_err(|error| match error {
                        // It could read the revision before this one.
                        Error::NotARecipient { .. } => Error::Removed,
                        other => other,
                    })?;
            let untrusted = |reason: String| Error::Untrusted {
                stream: stream.clone(),
                revision,
                reason,
            };
            signed.payload.check_follows(&registry).map_err(untrusted)?;
            let signer = &signed.payload.updated_by;
            if !registry
                .identities
                .get(signer)
                .is_some_and(|entry| signed.is_signed_by(&entry.signing_key))
            {
                return Err(untrusted(format!("it was not signed by {signer}")));
            }
            self.log.accept(&stream, revision, &bytes)?;
            registry = signed.payload;
        }
        Ok(registry)
    }

    /// The current revision of a bundle, or `None` if it does not exist.
    pub async fn bundle(&self, name: &BundleName) -> Result<Option<Bundle>> {
        Ok(self.bundle_and_registry(name).await?.0)
    }

    /// The last revision this machine accepted, without contacting the store.
    ///
    /// It has passed the same checks as any other, but there may be a newer one,
    /// and this identity may have been removed since.
    pub fn cached_bundle(&self, name: &BundleName) -> Result<Option<Bundle>> {
        let stream = Stream::Bundle(name.clone());
        let (Some((revision, bytes)), Some((registry_revision, registry))) = (
            self.log.cached(&stream)?,
            self.log.cached(&Stream::Registry)?,
        ) else {
            return Ok(None);
        };
        let registry: Signed<Registry> =
            self.open(&Stream::Registry, registry_revision, &registry)?;
        let signed = self.open(&stream, revision, &bytes)?;
        Bundle::check_signer(&signed, &registry.payload)?;
        Ok(Some(signed.payload))
    }

    /// The bundles in this identity's scope that [`Self::cached_bundle`] may have,
    /// according to the last registry this machine accepted.
    pub fn cached_bundle_names(&self) -> Result<Vec<BundleName>> {
        let Some((revision, bytes)) = self.log.cached(&Stream::Registry)? else {
            return Ok(Vec::new());
        };
        let registry: Registry = self.open(&Stream::Registry, revision, &bytes)?.payload;
        let (_, entry) = registry.find_active(&self.public)?;
        let mut names = self.log.cached_bundles();
        names.retain(|name| entry.scope.includes(name));
        Ok(names)
    }

    /// A specific revision of a bundle, which may be an old one.
    pub async fn bundle_at(&self, name: &BundleName, revision: Revision) -> Result<Bundle> {
        let stream = Stream::Bundle(name.clone());
        let bytes = self.log.read(&stream, revision).await?;
        let signed = self.open_bundle(&stream, revision, &bytes).await?;
        Bundle::check_signer(&signed, &self.registry().await?)?;
        Ok(signed.payload)
    }

    async fn open_bundle(
        &self,
        stream: &Stream,
        revision: Revision,
        bytes: &[u8],
    ) -> Result<Signed<Bundle>> {
        let result = self.open(stream, revision, bytes);
        if let Err(Error::NotARecipient { .. }) = result {
            // The registry may give the real reason: no trust yet, or removed.
            self.registry().await?;
        }
        result
    }

    /// Reads the bundle first, then a registry that is at least as new.
    ///
    /// In the other order, a bundle just re-encrypted without a removed identity
    /// could be combined with an older registry that still includes it, and a
    /// bundle signed by a new identity would look like a forgery.
    async fn bundle_and_registry(&self, name: &BundleName) -> Result<(Option<Bundle>, Registry)> {
        let stream = Stream::Bundle(name.clone());
        let Some(revision) = self.log.latest(&stream).await? else {
            return Ok((None, self.registry().await?));
        };
        let bytes = self.log.read(&stream, revision).await?;
        let signed = self.open_bundle(&stream, revision, &bytes).await?;
        let registry = self.registry().await?;
        Bundle::check_signer(&signed, &registry)?;
        self.log.accept(&stream, revision, &bytes)?;
        Ok((Some(signed.payload), registry))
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
        for attempt in 0..self.retry.attempts {
            let (current, registry) = self.bundle_and_registry(name).await?;
            let mut secrets = current
                .as_ref()
                .map(|bundle| bundle.secrets.clone())
                .unwrap_or_default();
            change(&mut secrets)?;
            let draft = Draft {
                name,
                secrets,
                restored_from: None,
                newest: current.as_ref().map(|bundle| bundle.revision),
                readers: current.as_ref().map(|bundle| &bundle.recipients),
            };
            if let Some(bundle) = &current
                && bundle.secrets == draft.secrets
                && bundle.recipients == refs(&registry.recipients_of(name))
            {
                return Ok(WriteOutcome {
                    revision: bundle.revision,
                    changed: false,
                    pending_recipients: Vec::new(),
                });
            }
            if let Some(outcome) = self.commit(draft, &registry, new_recipients).await? {
                return Ok(outcome);
            }
            self.retry.wait(attempt).await;
        }
        Err(self.too_many_conflicts(Stream::Bundle(name.clone())))
    }

    /// Encrypts a bundle to exactly the identities the registry says should have it.
    pub async fn reencrypt_bundle(&self, name: &BundleName) -> Result<WriteOutcome> {
        // Bundles are never deleted, so this cannot go stale before the write.
        if self
            .log
            .latest(&Stream::Bundle(name.clone()))
            .await?
            .is_none()
        {
            return Err(Error::BundleNotFound(name.clone()));
        }
        self.update_bundle(name, &NewRecipients::AllowAny, |_| Ok(()))
            .await
    }

    /// Re-encrypts a bundle after `removed` was revoked.
    ///
    /// If the removed identity wrote a revision too late for it to be accepted,
    /// this restores the last one that was.
    pub async fn reencrypt_after_removal(
        &self,
        name: &BundleName,
        removed: &IdentityEntry,
    ) -> Result<WriteOutcome> {
        match (
            self.reencrypt_bundle(name).await,
            removed.signed_until.get(name),
        ) {
            (Err(Error::Untrusted { .. }), Some(last)) => {
                self.rollback_bundle(name, *last, &NewRecipients::AllowAny)
                    .await
            }
            (result, _) => result,
        }
    }

    /// Writes the contents of an earlier revision as the next one.
    ///
    /// This also repairs a bundle whose newest revision is damaged or was
    /// written by someone who was not allowed to.
    pub async fn rollback_bundle(
        &self,
        name: &BundleName,
        to: Revision,
        new_recipients: &NewRecipients,
    ) -> Result<WriteOutcome> {
        let stream = Stream::Bundle(name.clone());
        for attempt in 0..self.retry.attempts {
            let newest = self
                .log
                .latest(&stream)
                .await?
                .ok_or_else(|| Error::BundleNotFound(name.clone()))?;
            let current = match self.bundle_at(name, newest).await {
                Ok(bundle) => Some(bundle),
                Err(
                    Error::Corrupt { .. }
                    | Error::Misplaced { .. }
                    | Error::Untrusted { .. }
                    | Error::NotARecipient {
                        stream: Stream::Bundle(_),
                        ..
                    },
                ) => None,
                Err(error) => return Err(error),
            };
            let source = self.bundle_at(name, to).await?;
            let registry = self.registry().await?;
            let draft = Draft {
                name,
                secrets: source.secrets,
                restored_from: Some(to),
                newest: Some(newest),
                readers: Some(
                    current
                        .as_ref()
                        .map_or(&source.recipients, |b| &b.recipients),
                ),
            };
            if let Some(outcome) = self.commit(draft, &registry, new_recipients).await? {
                return Ok(outcome);
            }
            self.retry.wait(attempt).await;
        }
        Err(self.too_many_conflicts(stream))
    }

    fn too_many_conflicts(&self, stream: Stream) -> Error {
        Error::TooManyConflicts {
            stream,
            attempts: self.retry.attempts,
        }
    }

    /// Writes the next revision of a bundle, or returns `None` if someone else did.
    async fn commit(
        &self,
        draft: Draft<'_>,
        registry: &Registry,
        new_recipients: &NewRecipients,
    ) -> Result<Option<WriteOutcome>> {
        let (author, entry) = registry.find_active(&self.public)?;
        if !entry.scope.includes(draft.name) {
            return Err(Error::OutOfScope(draft.name.clone()));
        }
        let recipients = registry.recipients_of(draft.name);
        if let Some(readers) = draft.readers {
            let refused: Vec<Label> = recipients
                .iter()
                .filter(|(_, key)| {
                    let fingerprint = key.fingerprint();
                    !readers.iter().any(|r| r.fingerprint == fingerprint)
                        && !new_recipients.allows(key)
                })
                .map(|(label, _)| label.clone())
                .collect();
            if !refused.is_empty() {
                return Err(Error::NewRecipients(refused));
            }
        }
        let bundle = Bundle {
            format: FORMAT,
            kind: Kind::Bundle,
            store: registry.store.clone(),
            bundle: draft.name.clone(),
            revision: match draft.newest {
                None => Revision::FIRST,
                Some(newest) => next(&Stream::Bundle(draft.name.clone()), newest)?,
            },
            updated_at: Utc::now(),
            updated_by: author.clone(),
            restored_from: draft.restored_from,
            recipients: refs(&recipients),
            secrets: draft.secrets,
        };
        if self.write(&bundle, recipients.values()).await? == Created::Conflict {
            return Ok(None);
        }
        self.drop_removed(bundle, recipients, registry.revision)
            .await
            .map(Some)
            .map_err(|(revision, source)| Error::RecipientsUnconfirmed {
                revision,
                source: Box::new(source),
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

    /// Adds an identity, or widens the scope of one that is already active.
    ///
    /// This does not re-encrypt any bundles. The new identity can read a bundle
    /// from its next revision onwards.
    pub async fn add_identity(
        &self,
        label: &Label,
        identity: &PublicIdentity,
        scope: &Scope,
    ) -> Result<Registry> {
        for attempt in 0..self.retry.attempts {
            let current = self.registry().await?;
            let author = current.find_active(&self.public)?.0.clone();
            let mut identities = current.identities.clone();
            match identities.get_mut(label) {
                Some(entry) if entry.status == IdentityStatus::Revoked => {
                    return Err(Error::InvalidRegistryChange(format!(
                        "{label} was removed, which is permanent; they need a new key and a new label"
                    )));
                }
                Some(entry) if entry.identity() != *identity => {
                    return Err(Error::InvalidRegistryChange(format!(
                        "{label} already has a different key; add the new one with another label, such as {label}-2"
                    )));
                }
                Some(entry) => entry.scope = entry.scope.union(scope),
                None => {
                    identities.insert(
                        label.clone(),
                        IdentityEntry {
                            public_key: identity.encryption.clone(),
                            signing_key: identity.signing,
                            scope: scope.clone(),
                            status: IdentityStatus::Active,
                            added_by: author.clone(),
                            added_at: Utc::now(),
                            signed_until: BTreeMap::new(),
                        },
                    );
                }
            }
            if let Some(registry) = self.replace_registry(current, author, identities).await? {
                return Ok(registry);
            }
            self.retry.wait(attempt).await;
        }
        Err(self.too_many_conflicts(Stream::Registry))
    }

    /// Revokes an identity.
    ///
    /// This does not re-encrypt any bundles, and the identity can read each one
    /// until that happens.
    pub async fn revoke_identity(&self, label: &Label) -> Result<Registry> {
        for attempt in 0..self.retry.attempts {
            let current = self.registry().await?;
            let author = current.find_active(&self.public)?.0.clone();
            let mut identities = current.identities.clone();
            let entry = identities
                .get_mut(label)
                .ok_or_else(|| Error::IdentityNotFound(label.clone()))?;
            if entry.status == IdentityStatus::Revoked {
                return Ok(current);
            }
            entry.status = IdentityStatus::Revoked;
            for name in self.log.bundles().await? {
                if entry.scope.includes(&name)
                    && let Some(newest) = self.log.latest(&Stream::Bundle(name.clone())).await?
                {
                    entry.signed_until.insert(name, newest);
                }
            }
            if let Some(registry) = self.replace_registry(current, author, identities).await? {
                return Ok(registry);
            }
            self.retry.wait(attempt).await;
        }
        Err(self.too_many_conflicts(Stream::Registry))
    }

    /// Writes the next registry, or returns `None` if someone else did.
    async fn replace_registry(
        &self,
        current: Registry,
        author: Label,
        identities: BTreeMap<Label, IdentityEntry>,
    ) -> Result<Option<Registry>> {
        if identities == current.identities {
            return Ok(Some(current));
        }
        let registry = Registry {
            format: FORMAT,
            kind: Kind::Registry,
            store: current.store.clone(),
            revision: next(&Stream::Registry, current.revision)?,
            updated_at: Utc::now(),
            updated_by: author,
            identities,
        };
        registry
            .check_follows(&current)
            .and_then(|()| registry.check())
            .map_err(Error::InvalidRegistryChange)?;
        let recipients: Vec<PublicIdentity> = registry
            .active()
            .map(|(_, entry)| entry.identity())
            .collect();
        let created = self.write(&registry, &recipients).await?;
        Ok((created == Created::Yes).then_some(registry))
    }

    async fn write<'a, T: Payload>(
        &self,
        payload: &T,
        recipients: impl IntoIterator<Item = &'a PublicIdentity>,
    ) -> Result<Created> {
        let (stream, revision) = (payload.stream(), payload.revision());
        let ciphertext = seal(payload, &self.key, recipients)?;
        let created = self.log.create(&stream, revision, &ciphertext).await?;
        if created == Created::Yes {
            self.log.accept(&stream, revision, &ciphertext)?;
        }
        Ok(created)
    }

    fn open<T: Payload>(
        &self,
        stream: &Stream,
        revision: Revision,
        bytes: &[u8],
    ) -> Result<Signed<T>> {
        let plaintext = crypto::decrypt(&self.key, bytes).map_err(|error| match error {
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
        model::parse(stream, revision, plaintext)
    }
}

/// Signs a payload, then encrypts it.
pub(crate) fn seal<'a, T: Payload>(
    payload: &T,
    key: &IdentityKey,
    recipients: impl IntoIterator<Item = &'a PublicIdentity>,
) -> Result<Bytes> {
    let plaintext = model::sign(payload, key)?;
    let recipients = recipients.into_iter().map(|identity| &identity.encryption);
    Ok(crypto::encrypt(recipients, &plaintext)?.into())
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
