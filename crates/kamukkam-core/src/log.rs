use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use object_store::{
    Error as StoreError, ObjectMeta, ObjectStore, ObjectStoreExt, PutMode, path::Path,
};

use crate::{
    BundleName, Error, Result, Revision, Seen, Stream, Witness, cache::Cache, crypto::sha256,
};

/// Far above any sensible bundle. Stops a hostile object from exhausting memory.
const MAX_OBJECT_BYTES: u64 = 32 * 1024 * 1024;

const REGISTRY: &str = "registry";
const BUNDLES: &str = "bundles";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionInfo {
    pub revision: Revision,
    pub written_at: DateTime<Utc>,
    /// Size of the encrypted object.
    pub size: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Created {
    Yes,
    /// Another writer already created this revision.
    Conflict,
}

/// Numbered, immutable objects under a prefix. Knows nothing about their content.
pub(crate) struct RevisionLog {
    store: Arc<dyn ObjectStore>,
    prefix: Path,
    witness: Arc<dyn Witness>,
    cache: Option<Cache>,
}

impl RevisionLog {
    pub fn new(store: Arc<dyn ObjectStore>, prefix: Path, witness: Arc<dyn Witness>) -> Self {
        Self {
            store,
            prefix,
            witness,
            cache: None,
        }
    }

    pub fn set_cache(&mut self, cache: Cache) {
        self.cache = Some(cache);
    }

    /// The revision this machine last accepted, if it still has a copy.
    pub fn cached(&self, stream: &Stream) -> Result<Option<(Revision, Bytes)>> {
        let (Some(cache), Some(seen)) = (&self.cache, self.witness.get(stream)?) else {
            return Ok(None);
        };
        Ok(cache
            .get(stream, &seen)
            .map(|bytes| (seen.revision, bytes.into())))
    }

    /// The bundles this machine may have a copy of.
    pub fn cached_bundles(&self) -> Vec<BundleName> {
        self.cache.as_ref().map(Cache::bundles).unwrap_or_default()
    }

    fn directory(&self, stream: &Stream) -> Path {
        match stream {
            Stream::Registry => self.prefix.clone().join(REGISTRY),
            Stream::Bundle(name) => self.prefix.clone().join(BUNDLES).join(name.as_str()),
        }
    }

    fn path(&self, stream: &Stream, revision: Revision) -> Path {
        self.directory(stream).join(revision.file_name())
    }

    /// What this machine last accepted.
    pub fn seen(&self, stream: &Stream) -> Result<Option<Seen>> {
        self.witness.get(stream)
    }

    /// The newest revision, refusing a store that has gone backwards.
    pub async fn latest(&self, stream: &Stream) -> Result<Option<Revision>> {
        // Read before listing. A concurrent reader may record a newer revision
        // while the listing is in progress, and that is not going backwards.
        let seen = self.witness.get(stream)?.map(|seen| seen.revision);
        let found = self
            .list(stream, seen.and_then(Revision::previous))
            .await?
            .into_iter()
            .map(|info| info.revision)
            .max();
        if let Some(seen) = seen
            && found.is_none_or(|found| found < seen)
        {
            // The listing above skipped older revisions. Look again without the
            // shortcut, to report what is really there.
            let remaining = self.revisions(stream).await?;
            return Err(Error::WentBackwards {
                stream: stream.clone(),
                seen,
                found: remaining.last().map(|info| info.revision),
            });
        }
        Ok(found)
    }

    /// Every revision, oldest first.
    pub async fn revisions(&self, stream: &Stream) -> Result<Vec<RevisionInfo>> {
        let mut revisions = self.list(stream, None).await?;
        revisions.sort_by_key(|info| info.revision);
        Ok(revisions)
    }

    async fn list(&self, stream: &Stream, after: Option<Revision>) -> Result<Vec<RevisionInfo>> {
        let directory = self.directory(stream);
        let objects: Vec<ObjectMeta> = match after {
            // Skipping known history keeps this to one request as history grows.
            Some(after) => {
                self.store
                    .list_with_offset(Some(&directory), &self.path(stream, after))
                    .try_collect()
                    .await?
            }
            None => self.store.list(Some(&directory)).try_collect().await?,
        };
        Ok(objects
            .into_iter()
            .filter_map(|object| {
                let mut parts = object.location.prefix_match(&directory)?;
                let name = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
                Some(RevisionInfo {
                    revision: Revision::from_file_name(name.as_ref())?,
                    written_at: object.last_modified,
                    size: object.size,
                })
            })
            .collect())
    }

    pub async fn bundles(&self) -> Result<Vec<BundleName>> {
        let directory = self.prefix.clone().join(BUNDLES);
        let listing = self.store.list_with_delimiter(Some(&directory)).await?;
        let mut names: Vec<BundleName> = listing
            .common_prefixes
            .iter()
            .filter_map(|path| path.filename()?.parse().ok())
            .collect();
        names.sort();
        Ok(names)
    }

    /// Fetches a revision. The caller must validate it, then call [`Self::accept`].
    pub async fn read(&self, stream: &Stream, revision: Revision) -> Result<Bytes> {
        // Revisions never change, so a copy known to be good saves a request.
        if let Some((cached, bytes)) = self.cached(stream)?
            && cached == revision
        {
            return Ok(bytes);
        }
        let bytes = match self.fetch(&self.path(stream, revision)).await {
            Err(Error::Store(StoreError::NotFound { .. })) => {
                return Err(Error::RevisionNotFound {
                    stream: stream.clone(),
                    revision,
                });
            }
            result => result?,
        };
        if let Some(seen) = self.witness.get(stream)?
            && seen.revision == revision
            && seen.hash != sha256(&bytes)
        {
            return Err(Error::ContentChanged {
                stream: stream.clone(),
                revision,
            });
        }
        Ok(bytes)
    }

    async fn fetch(&self, path: &Path) -> Result<Bytes> {
        let object = self.store.get(path).await?;
        check_size(object.meta.size)?;
        Ok(object.bytes().await?)
    }

    /// Remembers a revision as valid.
    pub fn accept(&self, stream: &Stream, revision: Revision, bytes: &[u8]) -> Result<()> {
        if let Some(cache) = &self.cache {
            cache.put(stream, revision, bytes);
        }
        self.witness.record(
            stream,
            Seen {
                revision,
                hash: sha256(bytes),
            },
        )?;
        if let Some(cache) = &self.cache {
            cache.prune(stream, revision);
        }
        Ok(())
    }

    /// Creates a revision only if it does not exist.
    pub async fn create(
        &self,
        stream: &Stream,
        revision: Revision,
        ciphertext: &Bytes,
    ) -> Result<Created> {
        check_size(ciphertext.len() as u64)?;
        let Err(error) = self.put(stream, revision, ciphertext).await else {
            return Ok(Created::Yes);
        };
        // The write may have succeeded even though the response was lost, and a
        // retry inside the client then reports a conflict with ourselves. Every
        // encryption is randomised, so identical bytes can only be our own.
        match self.fetch(&self.path(stream, revision)).await {
            Ok(existing) if existing == *ciphertext => Ok(Created::Yes),
            _ if matches!(error, StoreError::AlreadyExists { .. }) => Ok(Created::Conflict),
            Ok(_) => Ok(Created::Conflict),
            Err(_) => Err(error.into()),
        }
    }

    /// Confirms that the store refuses to create an existing revision again.
    ///
    /// Sends the same bytes, so a store that wrongly accepts them loses nothing.
    pub async fn check_create_is_exclusive(
        &self,
        stream: &Stream,
        revision: Revision,
        ciphertext: &Bytes,
    ) -> Result<()> {
        match self.put(stream, revision, ciphertext).await {
            Err(StoreError::AlreadyExists { .. }) => Ok(()),
            Ok(()) => Err(Error::CreateIfAbsentUnsupported),
            Err(error) => Err(error.into()),
        }
    }

    async fn put(
        &self,
        stream: &Stream,
        revision: Revision,
        ciphertext: &Bytes,
    ) -> object_store::Result<()> {
        self.store
            .put_opts(
                &self.path(stream, revision),
                ciphertext.clone().into(),
                PutMode::Create.into(),
            )
            .await
            .map(drop)
    }
}

fn check_size(actual: u64) -> Result<()> {
    if actual > MAX_OBJECT_BYTES {
        return Err(Error::TooLarge {
            actual,
            max: MAX_OBJECT_BYTES,
        });
    }
    Ok(())
}
