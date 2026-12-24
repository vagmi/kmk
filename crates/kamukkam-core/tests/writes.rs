//! Ordinary use, and many writers at once.

mod common;

use common::*;
use kamukkam_core::*;

#[tokio::test]
async fn secrets_round_trip_and_history_is_kept() {
    let f = fixture().await;
    assert_eq!(get(&f.vault, "myapp", "password").await, None);

    let first = set(&f.vault, "myapp", "password", "one").await.unwrap();
    assert_eq!((first.revision, first.changed), (revision(1), true));
    set(&f.vault, "myapp", "password", "two").await.unwrap();
    set(&f.vault, "other", "token", "x").await.unwrap();

    assert_eq!(get(&f.vault, "myapp", "password").await.unwrap(), "two");
    let old = f
        .vault
        .bundle_at(&bundle("myapp"), revision(1))
        .await
        .unwrap();
    assert_eq!(old.secrets[&key("password")], value("one"));

    let numbers: Vec<u32> = f
        .vault
        .revisions(&bundle("myapp"))
        .await
        .unwrap()
        .iter()
        .map(|info| info.revision.get())
        .collect();
    assert_eq!(numbers, [1, 2]);
    assert_eq!(
        f.vault.bundle_names().await.unwrap(),
        [bundle("myapp"), bundle("other")]
    );
}

#[tokio::test]
async fn nothing_is_written_when_nothing_changes() {
    let f = fixture().await;
    set(&f.vault, "myapp", "password", "one").await.unwrap();
    let again = set(&f.vault, "myapp", "password", "one").await.unwrap();
    assert_eq!((again.revision, again.changed), (revision(1), false));
}

#[tokio::test]
async fn a_failed_change_writes_nothing() {
    let f = fixture().await;
    let result = f
        .vault
        .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |secrets| {
            secrets.insert(key("a"), value("1"));
            Err(Error::KeyNotFound {
                bundle: bundle("myapp"),
                key: key("b"),
            })
        })
        .await;
    assert!(matches!(result, Err(Error::KeyNotFound { .. })));
    assert!(f.vault.bundle(&bundle("myapp")).await.unwrap().is_none());
}

#[tokio::test]
async fn no_plaintext_reaches_the_store() {
    let f = fixture().await;
    set(&f.vault, "myapp", "marker_key", "marker-value")
        .await
        .unwrap();
    let mut pending = vec![f.dir.path().to_path_buf()];
    let mut files = 0;
    while let Some(next) = pending.pop() {
        if next.is_dir() {
            pending.extend(std::fs::read_dir(next).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        files += 1;
        let bytes = std::fs::read(&next).unwrap();
        for needle in [&b"marker_key"[..], b"marker-value", b"dev", b"age1pq1"] {
            // "dev" is short enough to appear by chance in ciphertext, so only
            // look for it as it would appear in JSON.
            let needle = if needle == b"dev" { b"\"dev\"" } else { needle };
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{next:?}"
            );
        }
    }
    assert_eq!(files, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_writers_lose_no_updates() {
    const WRITERS: u32 = 8;
    const UPDATES: u32 = 6;
    let f = fixture().await;

    let mut tasks = tokio::task::JoinSet::new();
    for writer in 0..WRITERS {
        // Separate vaults, as if each writer were on its own machine.
        let vault = open(&f.store, &f.key).await;
        tasks.spawn(async move {
            for update in 0..UPDATES {
                vault
                    .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |secrets| {
                        // A counter shows lost read-modify-write cycles, and the
                        // separate keys show overwritten bundles.
                        let count: u32 = secrets.get(&key("count")).map_or(0, |v| {
                            std::str::from_utf8(v.expose()).unwrap().parse().unwrap()
                        });
                        secrets.insert(key("count"), value(&(count + 1).to_string()));
                        secrets.insert(key(&format!("w{writer}_{update}")), value("x"));
                        Ok(())
                    })
                    .await
                    .unwrap();
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }

    let total = WRITERS * UPDATES;
    assert_eq!(
        get(&f.vault, "myapp", "count").await.unwrap(),
        total.to_string()
    );
    let latest = f.vault.bundle(&bundle("myapp")).await.unwrap().unwrap();
    assert_eq!(latest.secrets.len() as u32, total + 1);
    assert_eq!(latest.revision, revision(total));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_registry_changes_are_all_kept() {
    let f = fixture().await;
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..8 {
        let vault = open(&f.store, &f.key).await;
        tasks.spawn(async move {
            add(
                &vault,
                &format!("vm-{n}"),
                &IdentityKey::generate(),
                only(&["myapp"]),
            )
            .await
            .unwrap();
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    let registry = f.vault.registry().await.unwrap();
    assert_eq!(registry.identities.len(), 9);
    assert_eq!(registry.revision, revision(9));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn readers_sharing_a_witness_never_see_a_false_rollback() {
    let f = fixture().await;
    set(&f.vault, "myapp", "n", "0").await.unwrap();
    let witness = std::sync::Arc::new(MemoryWitness::default());
    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let vault = open_with(&f.store, &f.key, witness.clone()).await;
        readers.spawn(async move {
            for _ in 0..40 {
                vault.bundle(&bundle("myapp")).await.unwrap().unwrap();
            }
        });
    }
    for n in 1..30 {
        set(&f.vault, "myapp", "n", &n.to_string()).await.unwrap();
    }
    while let Some(result) = readers.join_next().await {
        result.unwrap();
    }
}
