//! Stores that misbehave.

mod common;

use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

use async_trait::async_trait;
use common::*;
use futures::{StreamExt, future::BoxFuture, stream::BoxStream};
use kamukkam_core::*;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMode, PutMultipartOptions, PutOptions, PutPayload, PutResult, Result as StoreResult,
    client::{HttpError, HttpErrorKind},
    memory::InMemory,
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// Accepts every write, replacing what was there.
    IgnoresCreate,
    /// Saves the object, then reports a network failure.
    LosesResponses,
    /// Saves the object, then reports a conflict, as a client that retries would.
    ConflictsWithItself,
    /// Fails without saving.
    RefusesWrites,
    /// Cannot be reached at all, once `remaining` is above zero.
    Offline,
}

struct Faulty {
    inner: InMemory,
    fault: Fault,
    /// The number of writes to misbehave on.
    remaining: AtomicU32,
    /// Runs once, straight after the next object is read.
    after_read: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl fmt::Debug for Faulty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Faulty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Faulty({:?})", self.fault)
    }
}

impl Faulty {
    fn check_reachable(&self) -> StoreResult<()> {
        if self.fault == Fault::Offline && self.remaining.load(Ordering::SeqCst) > 0 {
            return Err(network_error());
        }
        Ok(())
    }
}

fn network_error() -> object_store::Error {
    object_store::Error::Generic {
        store: "faulty",
        source: Box::new(HttpError::new(
            HttpErrorKind::Connect,
            std::io::Error::other("connection reset"),
        )),
    }
}

#[async_trait]
impl ObjectStore for Faulty {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        mut opts: PutOptions,
    ) -> StoreResult<PutResult> {
        // Tests write one at a time, so this does not need to be a single step.
        let faulty = self.remaining.load(Ordering::SeqCst) > 0;
        if faulty {
            self.remaining.fetch_sub(1, Ordering::SeqCst);
        }
        if !faulty {
            return self.inner.put_opts(location, payload, opts).await;
        }
        match self.fault {
            Fault::IgnoresCreate => {
                opts.mode = PutMode::Overwrite;
                self.inner.put_opts(location, payload, opts).await
            }
            Fault::LosesResponses => {
                self.inner.put_opts(location, payload, opts).await?;
                Err(network_error())
            }
            Fault::ConflictsWithItself => {
                self.inner.put_opts(location, payload, opts).await?;
                Err(object_store::Error::AlreadyExists {
                    path: location.to_string(),
                    source: "conflict".into(),
                })
            }
            Fault::RefusesWrites | Fault::Offline => Err(network_error()),
        }
    }
    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> StoreResult<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }
    async fn get_opts(&self, location: &Path, options: GetOptions) -> StoreResult<GetResult> {
        self.check_reachable()?;
        let result = self.inner.get_opts(location, options).await;
        let work = self.after_read.lock().unwrap().take();
        if let Some(work) = work {
            work.await;
        }
        result
    }
    fn delete_stream(
        &self,
        locations: BoxStream<'static, StoreResult<Path>>,
    ) -> BoxStream<'static, StoreResult<Path>> {
        self.inner.delete_stream(locations)
    }
    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, StoreResult<ObjectMeta>> {
        match self.check_reachable() {
            Ok(()) => self.inner.list(prefix),
            Err(error) => futures::stream::once(async { Err(error) }).boxed(),
        }
    }
    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> StoreResult<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }
    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> StoreResult<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

async fn faulty(fault: Fault, times: u32) -> (Arc<Faulty>, Vault) {
    let store = Arc::new(Faulty {
        inner: InMemory::new(),
        fault,
        remaining: AtomicU32::new(times),
        after_read: Mutex::new(None),
    });
    let dynamic: Arc<dyn ObjectStore> = store.clone();
    let vault = open(&dynamic, &IdentityKey::generate()).await;
    (store, vault)
}

#[tokio::test]
async fn init_rejects_a_store_that_ignores_create() {
    let (_, vault) = faulty(Fault::IgnoresCreate, u32::MAX).await;
    assert!(matches!(
        vault.init(label("dev")).await,
        Err(Error::CreateIfAbsentUnsupported)
    ));
}

#[tokio::test]
async fn init_runs_once() {
    let f = fixture().await;
    let newcomer = open(&f.store, &IdentityKey::generate()).await;
    assert!(matches!(
        newcomer.init(label("dev")).await,
        Err(Error::AlreadyInitialised)
    ));
    let empty: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    assert!(matches!(
        open(&empty, &f.key).await.registry().await,
        Err(Error::NotInitialised)
    ));
}

#[tokio::test]
async fn a_write_that_landed_is_not_repeated() {
    for fault in [Fault::LosesResponses, Fault::ConflictsWithItself] {
        let (store, vault) = faulty(fault, 0).await;
        vault.init(label("dev")).await.unwrap();
        store.remaining.store(1, Ordering::SeqCst);
        let mut runs = 0;
        let outcome = vault
            .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |secrets| {
                runs += 1;
                secrets.insert(key("n"), value(&runs.to_string()));
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!((runs, outcome.revision), (1, revision(1)), "{fault:?}");
    }
}

#[tokio::test]
async fn a_write_that_failed_is_an_error() {
    let (store, vault) = faulty(Fault::RefusesWrites, 0).await;
    vault.init(label("dev")).await.unwrap();
    store.remaining.store(1, Ordering::SeqCst);
    assert!(matches!(
        set(&vault, "myapp", "password", "x").await,
        Err(Error::Store(_))
    ));
    assert!(vault.bundle(&bundle("myapp")).await.unwrap().is_none());
}

#[tokio::test]
async fn a_removal_between_two_reads_is_respected() {
    let (store, _) = faulty(Fault::RefusesWrites, 0).await;
    let dynamic: Arc<dyn ObjectStore> = store.clone();
    let dev = IdentityKey::generate();
    let vault = open(&dynamic, &dev).await;
    vault.init(label("dev")).await.unwrap();
    add(&vault, "vm", &IdentityKey::generate(), Scope::All)
        .await
        .unwrap();
    set(&vault, "myapp", "password", "one").await.unwrap();

    // A write reads a bundle and the registry. Remove `vm` between the two.
    let other = open(&dynamic, &dev).await;
    *store.after_read.lock().unwrap() = Some(Box::pin(async move {
        revoke(&other, "vm").await.unwrap();
        other
            .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |_| Ok(()))
            .await
            .unwrap();
    }));
    vault
        .update_bundle(&bundle("myapp"), &NewRecipients::AllowAny, |secrets| {
            secrets.insert(key("password"), value("two"));
            Ok(())
        })
        .await
        .unwrap();

    // Revision 2 is the removal. Nothing from then on may include `vm`, even
    // briefly.
    let revisions = vault.revisions(&bundle("myapp")).await.unwrap();
    assert_eq!(revisions.len(), 3);
    for info in &revisions[1..] {
        let written = vault
            .bundle_at(&bundle("myapp"), info.revision)
            .await
            .unwrap();
        assert!(written.recipients.iter().all(|r| r.label != label("vm")));
    }
}

#[tokio::test]
async fn the_saved_copy_works_without_the_store() {
    let (store, _) = faulty(Fault::Offline, 0).await;
    let dynamic: Arc<dyn ObjectStore> = store.clone();
    let folder = tempfile::tempdir().unwrap();
    let key = IdentityKey::generate();
    let vault = open(&dynamic, &key).await.with_cache(folder.path());
    vault.init(label("dev")).await.unwrap();
    let name = bundle("myapp");
    assert!(vault.cached_bundle(&name).unwrap().is_none());
    for value in ["one", "two", "three"] {
        set(&vault, "myapp", "password", value).await.unwrap();
    }

    store.remaining.store(1, Ordering::SeqCst);
    let error = vault.bundle(&name).await.unwrap_err();
    assert!(error.is_unreachable(), "{error}");
    let saved = vault.cached_bundle(&name).unwrap().unwrap();
    assert_eq!(
        (saved.revision, &saved.secrets[&common::key("password")]),
        (revision(3), &value("three"))
    );
    // Only the newest is kept, and it is encrypted.
    let files: Vec<_> = std::fs::read_dir(folder.path().join("bundles/myapp"))
        .unwrap()
        .collect();
    assert_eq!(files.len(), 1);
    let file = files[0].as_ref().unwrap().path();
    let bytes = std::fs::read(&file).unwrap();
    assert!(!bytes.windows(5).any(|window| window == b"three"));

    // A damaged or missing copy is never used, and is replaced when online.
    std::fs::write(&file, "junk").unwrap();
    assert!(vault.cached_bundle(&name).unwrap().is_none());
    store.remaining.store(0, Ordering::SeqCst);
    assert_eq!(get(&vault, "myapp", "password").await.unwrap(), "three");
    assert!(vault.cached_bundle(&name).unwrap().is_some());
    // Answers that are not about reaching the store do not count.
    assert!(!Error::NotTrusted.is_unreachable());
    let missing = vault.bundle_at(&name, revision(9)).await.unwrap_err();
    assert!(!missing.is_unreachable());
}
