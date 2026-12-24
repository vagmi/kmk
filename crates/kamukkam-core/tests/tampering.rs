//! What someone with bucket access, but no identity, can try.

mod common;

use std::sync::Arc;

use common::*;
use kamukkam_core::*;
use object_store::ObjectStoreExt;

async fn two_revisions() -> Fixture {
    let f = fixture().await;
    set(&f.vault, "myapp", "password", "one").await.unwrap();
    set(&f.vault, "myapp", "password", "two").await.unwrap();
    f
}

/// Checks a vault that has seen the store before, and one that has not.
async fn assert_misplaced(f: &Fixture, name: &str) {
    for vault in [&f.vault, &open(&f.store, &f.key).await] {
        let error = vault.bundle(&bundle(name)).await.unwrap_err();
        assert!(matches!(error, Error::Misplaced { .. }), "{error}");
    }
}

#[tokio::test]
async fn an_old_revision_copied_forward_is_rejected() {
    let f = two_revisions().await;
    copy(
        &f.store,
        "bundles/myapp/00000001.age",
        "bundles/myapp/00000003.age",
    )
    .await;
    assert_misplaced(&f, "myapp").await;
}

#[tokio::test]
async fn another_bundle_is_rejected() {
    let f = two_revisions().await;
    set(&f.vault, "other", "password", "evil").await.unwrap();
    copy(
        &f.store,
        "bundles/other/00000001.age",
        "bundles/fresh/00000001.age",
    )
    .await;
    assert_misplaced(&f, "fresh").await;
}

#[tokio::test]
async fn the_registry_is_not_a_bundle_and_a_bundle_is_not_the_registry() {
    let f = two_revisions().await;
    copy(
        &f.store,
        "registry/00000001.age",
        "bundles/fresh/00000001.age",
    )
    .await;
    assert_misplaced(&f, "fresh").await;

    copy(
        &f.store,
        "bundles/myapp/00000002.age",
        "registry/00000002.age",
    )
    .await;
    assert!(matches!(
        f.vault.registry().await,
        Err(Error::Misplaced { .. })
    ));
}

#[tokio::test]
async fn deleting_the_newest_revision_is_noticed() {
    let f = two_revisions().await;
    f.store
        .delete(&path("bundles/myapp/00000002.age"))
        .await
        .unwrap();
    let error = f.vault.bundle(&bundle("myapp")).await.unwrap_err();
    assert!(
        matches!(error, Error::WentBackwards { found: Some(found), .. } if found == revision(1)),
        "{error}"
    );
    f.store
        .delete(&path("bundles/myapp/00000001.age"))
        .await
        .unwrap();
    assert!(matches!(
        f.vault.bundle(&bundle("myapp")).await,
        Err(Error::WentBackwards { found: None, .. })
    ));
    // Writing must not quietly restart the history either.
    assert!(matches!(
        set(&f.vault, "myapp", "password", "three").await,
        Err(Error::WentBackwards { .. })
    ));
}

#[tokio::test]
async fn a_rollback_is_noticed_by_a_later_process() {
    let f = two_revisions().await;
    let dir = tempfile::tempdir().unwrap();
    let reopen = async || {
        let witness = Arc::new(FileWitness::new(dir.path().join("seen.json")));
        open_with(&f.store, &f.key, witness).await
    };
    assert_eq!(
        get(&reopen().await, "myapp", "password").await.unwrap(),
        "two"
    );
    f.store
        .delete(&path("bundles/myapp/00000002.age"))
        .await
        .unwrap();
    assert!(matches!(
        reopen().await.bundle(&bundle("myapp")).await,
        Err(Error::WentBackwards { .. })
    ));
}

#[tokio::test]
async fn a_replaced_revision_is_noticed() {
    let f = two_revisions().await;
    // A valid payload with the right path, but not the one already seen.
    let forged = fixture().await;
    add(&forged.vault, "dev2", &f.key, Scope::All)
        .await
        .unwrap();
    let vault = open(&forged.store, &f.key).await;
    set(&vault, "myapp", "password", "evil").await.unwrap();
    set(&vault, "myapp", "password", "evil2").await.unwrap();
    let name = path("bundles/myapp/00000002.age");
    let bytes = forged
        .store
        .get(&name)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    f.store.put(&name, bytes.into()).await.unwrap();

    assert!(matches!(
        f.vault.bundle(&bundle("myapp")).await,
        Err(Error::ContentChanged { .. })
    ));
}

#[tokio::test]
async fn damaged_and_unrelated_objects() {
    let f = two_revisions().await;
    // Objects that are not revisions are ignored.
    for name in ["notes.txt", "3.age", "00000009.sig", "sub/00000009.age"] {
        f.store
            .put(&path(&format!("bundles/myapp/{name}")), "junk".into())
            .await
            .unwrap();
    }
    assert_eq!(get(&f.vault, "myapp", "password").await.unwrap(), "two");

    // A revision that cannot be read is an error, not a reason to use an older one.
    f.store
        .put(&path("bundles/myapp/00000003.age"), "junk".into())
        .await
        .unwrap();
    assert!(matches!(
        f.vault.bundle(&bundle("myapp")).await,
        Err(Error::Corrupt { .. })
    ));
}
