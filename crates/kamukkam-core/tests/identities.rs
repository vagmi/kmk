//! Who can read what, including when that changes in the middle of a write.

mod common;

use common::*;
use kamukkam_core::*;

async fn with_vm() -> (Fixture, Vault) {
    let f = fixture().await;
    set(&f.vault, "myapp", "password", "one").await.unwrap();
    let vm_key = IdentityKey::generate();
    let vm = open(&f.store, &vm_key);
    add(&f.vault, "vm", entry(&vm_key, only(&["myapp", "late"])))
        .await
        .unwrap();
    (f, vm)
}

async fn grant(vault: &Vault, name: &str) -> WriteOutcome {
    vault
        .update_bundle(&bundle(name), &NewRecipients::AllowAny, |_| Ok(()))
        .await
        .unwrap()
}

#[tokio::test]
async fn new_identities_read_from_the_next_revision() {
    let (f, vm) = with_vm().await;
    assert!(matches!(
        vm.bundle(&bundle("myapp")).await,
        Err(Error::NotARecipient { .. })
    ));
    assert!(grant(&f.vault, "myapp").await.changed);
    assert_eq!(get(&vm, "myapp", "password").await.unwrap(), "one");
    assert!(matches!(
        vm.bundle_at(&bundle("myapp"), revision(1)).await,
        Err(Error::NotARecipient { .. })
    ));
}

#[tokio::test]
async fn granting_access_needs_approval() {
    let (f, _) = with_vm().await;
    let error = set(&f.vault, "myapp", "password", "two").await.unwrap_err();
    assert!(
        matches!(&error, Error::NewRecipients(who) if *who == [label("vm")]),
        "{error}"
    );
    assert_eq!(get(&f.vault, "myapp", "password").await.unwrap(), "one");

    // Approving one key does not approve another.
    let wrong = NewRecipients::Approve([f.key.public().fingerprint()].into());
    let attempt = f
        .vault
        .update_bundle(&bundle("myapp"), &wrong, |_| Ok(()))
        .await;
    assert!(matches!(attempt, Err(Error::NewRecipients(_))));

    let vm = &f.vault.registry().await.unwrap().identities[&label("vm")];
    let right = NewRecipients::Approve([vm.public_key.fingerprint()].into());
    f.vault
        .update_bundle(&bundle("myapp"), &right, |_| Ok(()))
        .await
        .unwrap();
    // Once granted, ordinary writes need no approval.
    set(&f.vault, "myapp", "password", "two").await.unwrap();
}

#[tokio::test]
async fn scope_is_respected() {
    let (f, vm) = with_vm().await;
    set(&f.vault, "private", "token", "x").await.unwrap();
    assert!(matches!(
        vm.bundle(&bundle("private")).await,
        Err(Error::NotARecipient { .. })
    ));
    assert!(matches!(
        set(&vm, "elsewhere", "token", "x").await,
        Err(Error::OutOfScope(_))
    ));
}

#[tokio::test]
async fn removed_identities_cannot_read_new_revisions() {
    let (f, vm) = with_vm().await;
    grant(&f.vault, "myapp").await;
    revoke(&f.vault, "vm").await.unwrap();
    set(&f.vault, "myapp", "password", "two").await.unwrap();

    assert!(matches!(
        vm.bundle(&bundle("myapp")).await,
        Err(Error::NotARecipient { .. })
    ));
    assert!(matches!(
        vm.registry().await,
        Err(Error::NotARecipient { .. })
    ));
    // Old revisions stay readable. That is why removal calls for rotation.
    vm.bundle_at(&bundle("myapp"), revision(2)).await.unwrap();
}

#[tokio::test]
async fn an_identity_removed_during_a_write_loses_access() {
    let (f, vm) = with_vm().await;
    let other = open(&f.store, &f.key);
    let mut first = true;
    // `late` does not exist yet, so whoever removes `vm` cannot find it.
    let outcome = f
        .vault
        .update_bundle(&bundle("late"), &NewRecipients::Refuse, |secrets| {
            if std::mem::take(&mut first) {
                meanwhile(async { drop(revoke(&other, "vm").await.unwrap()) });
            }
            secrets.insert(key("token"), value("x"));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(outcome.revision, revision(2));
    assert!(matches!(
        vm.bundle(&bundle("late")).await,
        Err(Error::NotARecipient { .. })
    ));
    assert_eq!(get(&f.vault, "late", "token").await.unwrap(), "x");
}

#[tokio::test]
async fn a_slow_writer_cannot_restore_a_removed_identity() {
    let (f, vm) = with_vm().await;
    grant(&f.vault, "myapp").await;
    let other = open(&f.store, &f.key);
    let mut runs = 0;
    f.vault
        .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |secrets| {
            runs += 1;
            if runs == 1 {
                // The whole removal happens after this writer read the registry.
                meanwhile(async {
                    revoke(&other, "vm").await.unwrap();
                    grant(&other, "myapp").await;
                });
            }
            secrets.insert(key("password"), value("two"));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(runs, 2, "the first attempt must have lost the race");
    let latest = f.vault.bundle(&bundle("myapp")).await.unwrap().unwrap();
    assert_eq!(latest.recipients.len(), 1);
    assert!(vm.bundle(&bundle("myapp")).await.is_err());
}

#[tokio::test]
async fn an_identity_added_during_a_write_is_reported() {
    let f = fixture().await;
    let other = open(&f.store, &f.key);
    let new = entry(&IdentityKey::generate(), Scope::All);
    let outcome = f
        .vault
        .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |secrets| {
            meanwhile(async { drop(add(&other, "late", new.clone()).await.unwrap()) });
            secrets.insert(key("token"), value("x"));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(outcome.pending_recipients, [label("late")]);
}

#[tokio::test]
async fn registry_rules() {
    let (f, vm) = with_vm().await;
    let refused = |result: Result<Registry>| {
        assert!(
            matches!(result, Err(Error::InvalidRegistryChange(_))),
            "{result:?}"
        );
    };
    // The last identity with full scope must stay.
    refused(revoke(&f.vault, "dev").await);
    // A public key belongs to one identity.
    refused(add(&f.vault, "copy", entry(&f.key, Scope::All)).await);
    // Labels are not reused, deleted or revived.
    refused(add(&f.vault, "vm", entry(&IdentityKey::generate(), Scope::All)).await);
    refused(
        f.vault
            .update_registry(|identities| {
                identities.remove(&label("vm"));
                Ok(())
            })
            .await,
    );
    revoke(&f.vault, "vm").await.unwrap();
    refused(
        f.vault
            .update_registry(|identities| {
                identities.get_mut(&label("vm")).unwrap().status = IdentityStatus::Active;
                Ok(())
            })
            .await,
    );
    assert!(vm.registry().await.is_err());
}
