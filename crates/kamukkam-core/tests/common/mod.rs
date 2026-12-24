#![allow(dead_code)]

use std::{sync::Arc, time::Duration};

use futures::TryStreamExt;
use kamukkam_core::*;
use object_store::{ObjectStore, ObjectStoreExt, local::LocalFileSystem, path::Path};
use sha2::{Digest, Sha256};

pub const PREFIX: &str = "test/prod";

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub store: Arc<dyn ObjectStore>,
    pub key: IdentityKey,
    pub vault: Vault,
}

/// Opens the store as if on a new machine, trusting its newest registry. An
/// identity that is not in the registry yet is left without trust.
pub async fn open(store: &Arc<dyn ObjectStore>, key: &IdentityKey) -> Vault {
    open_with(store, key, Arc::new(MemoryWitness::default())).await
}

pub async fn open_with(
    store: &Arc<dyn ObjectStore>,
    key: &IdentityKey,
    witness: Arc<dyn Witness>,
) -> Vault {
    let vault = untrusting(store, key, witness);
    if let Some(anchor) = newest_registry(store).await {
        let _ = vault.trust(&anchor).await;
    }
    vault
}

pub fn untrusting(
    store: &Arc<dyn ObjectStore>,
    key: &IdentityKey,
    witness: Arc<dyn Witness>,
) -> Vault {
    Vault::new(store.clone(), Path::from(PREFIX), key.clone(), witness).with_retry(RetryPolicy {
        attempts: 200,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(20),
    })
}

/// Works out a trust code independently of the library.
pub async fn newest_registry(store: &Arc<dyn ObjectStore>) -> Option<Anchor> {
    let objects: Vec<_> = store
        .list(Some(&path("registry")))
        .try_collect()
        .await
        .unwrap();
    let newest = objects.into_iter().map(|o| o.location).max()?;
    let number: u32 = newest.filename()?.strip_suffix(".age")?.parse().unwrap();
    let bytes = store.get(&newest).await.unwrap().bytes().await.unwrap();
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!("{number}-{}", &hex[..32]).parse().unwrap())
}

/// An initialised store on the local file system, with one identity, `dev`.
pub async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFileSystem::new_with_prefix(dir.path()).unwrap());
    let key = IdentityKey::generate();
    let vault = open(&store, &key).await;
    vault.init(label("dev")).await.unwrap();
    Fixture {
        dir,
        store,
        key,
        vault,
    }
}

pub fn label(name: &str) -> Label {
    name.parse().unwrap()
}

pub fn bundle(name: &str) -> BundleName {
    name.parse().unwrap()
}

pub fn key(name: &str) -> KeyName {
    name.parse().unwrap()
}

pub fn value(text: &str) -> SecretValue {
    SecretValue::new(text.as_bytes().to_vec()).unwrap()
}

pub fn revision(number: u32) -> Revision {
    number.try_into().unwrap()
}

pub fn path(relative: &str) -> Path {
    Path::from(format!("{PREFIX}/{relative}"))
}

pub async fn set(vault: &Vault, name: &str, k: &str, v: &str) -> Result<WriteOutcome> {
    vault
        .update_bundle(&bundle(name), &NewRecipients::Refuse, |secrets| {
            secrets.insert(key(k), value(v));
            Ok(())
        })
        .await
}

pub async fn get(vault: &Vault, name: &str, k: &str) -> Option<String> {
    let found = vault.bundle(&bundle(name)).await.unwrap()?;
    let value = found.secrets.get(&key(k))?;
    Some(String::from_utf8(value.expose().to_vec()).unwrap())
}

pub fn only(names: &[&str]) -> Scope {
    Scope::Bundles(names.iter().map(|name| bundle(name)).collect())
}

pub async fn add(vault: &Vault, name: &str, key: &IdentityKey, scope: Scope) -> Result<Registry> {
    vault
        .add_identity(&label(name), &key.public(), &scope)
        .await
}

pub async fn revoke(vault: &Vault, name: &str) -> Result<Registry> {
    vault.revoke_identity(&label(name)).await
}

pub async fn copy(store: &Arc<dyn ObjectStore>, from: &str, to: &str) {
    let bytes = store.get(&path(from)).await.unwrap().bytes().await.unwrap();
    store.put(&path(to), bytes.into()).await.unwrap();
}

/// Runs async work from inside a synchronous `change` callback, to place it at
/// an exact point in the middle of another write.
pub fn meanwhile<F: Future<Output = ()> + Send>(work: F) {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(work)
            })
            .join()
            .unwrap();
    });
}
