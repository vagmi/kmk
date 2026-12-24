//! Who can read what, including when that changes in the middle of a write.

mod common;

use common::*;
use kamukkam_core::{secrecy::ExposeSecret, *};

async fn with_vm() -> (Fixture, Vault) {
    let f = fixture().await;
    set(&f.vault, "myapp", "password", "one").await.unwrap();
    let vm_key = IdentityKey::generate();
    add(&f.vault, "vm", &vm_key, only(&["myapp", "late"]))
        .await
        .unwrap();
    let vm = open(&f.store, &vm_key).await;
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
    let right = NewRecipients::Approve([vm.identity().fingerprint()].into());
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
    let f = fixture().await;
    let vm_key = IdentityKey::generate();
    set(&f.vault, "myapp", "password", "one").await.unwrap();
    add(&f.vault, "vm", &vm_key, only(&["myapp"]))
        .await
        .unwrap();
    let vm = open(&f.store, &vm_key).await;
    grant(&f.vault, "myapp").await;
    revoke(&f.vault, "vm").await.unwrap();
    set(&f.vault, "myapp", "password", "two").await.unwrap();

    assert!(matches!(
        vm.bundle(&bundle("myapp")).await,
        Err(Error::Removed)
    ));
    assert!(matches!(vm.registry().await, Err(Error::Removed)));
    // Nor old ones, with this library. But the old files have not changed, and
    // its key still opens them. That is why removal calls for rotation.
    let old = vm.bundle_at(&bundle("myapp"), revision(2)).await;
    assert!(matches!(old, Err(Error::Removed)));
    let file = f.dir.path().join(PREFIX).join("bundles/myapp/00000002.age");
    let saved = vm_key.to_secret_string();
    let age_key: age::pq::Identity = saved.expose_secret().parse().unwrap();
    assert!(age::decrypt(&age_key, &std::fs::read(file).unwrap()).is_ok());
}

#[tokio::test]
async fn an_identity_removed_during_a_write_loses_access() {
    let (f, vm) = with_vm().await;
    let other = open(&f.store, &f.key).await;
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
        Err(Error::Removed)
    ));
    assert_eq!(get(&f.vault, "late", "token").await.unwrap(), "x");
}

#[tokio::test]
async fn a_slow_writer_cannot_restore_a_removed_identity() {
    let (f, vm) = with_vm().await;
    grant(&f.vault, "myapp").await;
    let other = open(&f.store, &f.key).await;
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
    let other = open(&f.store, &f.key).await;
    let new = IdentityKey::generate();
    let outcome = f
        .vault
        .update_bundle(&bundle("myapp"), &NewRecipients::Refuse, |secrets| {
            meanwhile(async { drop(add(&other, "late", &new, Scope::All).await.unwrap()) });
            secrets.insert(key("token"), value("x"));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(outcome.pending_recipients, [label("late")]);
}

#[tokio::test]
async fn registry_rules() {
    let (f, _) = with_vm().await;
    let refused = |result: Result<Registry>| {
        assert!(
            matches!(result, Err(Error::InvalidRegistryChange(_))),
            "{result:?}"
        );
    };
    let new = IdentityKey::generate();
    refused(revoke(&f.vault, "dev").await);
    refused(add(&f.vault, "copy", &f.key, Scope::All).await);
    refused(add(&f.vault, "vm", &new, Scope::All).await);
    assert!(matches!(
        revoke(&f.vault, "nobody").await,
        Err(Error::IdentityNotFound(_))
    ));

    let before = revoke(&f.vault, "vm").await.unwrap().revision;
    assert_eq!(revoke(&f.vault, "vm").await.unwrap().revision, before);
    // Not even with new keys: a label always means the same identity.
    refused(add(&f.vault, "vm", &new, only(&["myapp"])).await);
    // Nor with the old ones, which must not look like it worked.
    let (f, _) = with_vm().await;
    let old = f.vault.registry().await.unwrap().identities[&label("vm")].identity();
    revoke(&f.vault, "vm").await.unwrap();
    for name in ["vm", "vm-2"] {
        let (name, scope) = (label(name), only(&["myapp"]));
        refused(f.vault.add_identity(&name, &old, &scope).await);
    }
}

#[tokio::test]
async fn scope_can_be_widened_but_not_beyond_your_own() {
    let (f, vm) = with_vm().await;
    let registry = f.vault.registry().await.unwrap();
    let vm_keys = registry.identities[&label("vm")].identity();
    let registry = f
        .vault
        .add_identity(&label("vm"), &vm_keys, &only(&["extra"]))
        .await
        .unwrap();
    assert_eq!(
        registry.identities[&label("vm")].scope,
        only(&["myapp", "late", "extra"])
    );

    let new = IdentityKey::generate();
    assert!(add(&vm, "vm2", &new, only(&["myapp"])).await.is_ok());
    for scope in [Scope::All, only(&["myapp", "private"])] {
        assert!(matches!(
            add(&vm, "vm3", &IdentityKey::generate(), scope).await,
            Err(Error::InvalidRegistryChange(_))
        ));
    }
    assert!(matches!(
        revoke(&vm, "dev").await,
        Err(Error::InvalidRegistryChange(_))
    ));
}

#[tokio::test]
async fn a_new_machine_needs_the_right_code() {
    let (f, _) = with_vm().await;
    let key = IdentityKey::generate();
    add(&f.vault, "vm2", &key, Scope::All).await.unwrap();
    let code = f.vault.anchor().unwrap().to_string();

    let machine = || {
        let witness = std::sync::Arc::new(MemoryWitness::default());
        untrusting(&f.store, &key, witness)
    };
    let new = machine();
    assert!(matches!(new.registry().await, Err(Error::NotTrusted)));
    assert!(matches!(
        new.bundle(&bundle("myapp")).await,
        Err(Error::NotARecipient { .. } | Error::NotTrusted)
    ));
    assert!(matches!(new.anchor(), Err(Error::NotTrusted)));

    let last = if code.ends_with('0') { "1" } else { "0" };
    let wrong = format!("{}{last}", &code[..code.len() - 1]);
    assert!(matches!(
        new.trust(&wrong.parse().unwrap()).await,
        Err(Error::AnchorMismatch)
    ));
    // A failed attempt must leave nothing behind.
    assert!(matches!(new.registry().await, Err(Error::NotTrusted)));

    // The code still works after others have changed the registry.
    add(&f.vault, "vm3", &IdentityKey::generate(), Scope::All)
        .await
        .unwrap();
    let registry = new.trust(&code.parse().unwrap()).await.unwrap();
    assert_eq!(registry.identities.len(), 4);
    new.registry().await.unwrap();
}

#[tokio::test]
async fn rollback_writes_a_new_revision_for_the_current_recipients() {
    let (f, vm) = with_vm().await;
    grant(&f.vault, "myapp").await;
    set(&f.vault, "myapp", "password", "three").await.unwrap();
    revoke(&f.vault, "vm").await.unwrap();

    let outcome = f
        .vault
        .rollback_bundle(&bundle("myapp"), revision(2), &NewRecipients::Refuse)
        .await
        .unwrap();
    assert_eq!(outcome.revision, revision(4));
    let latest = f.vault.bundle(&bundle("myapp")).await.unwrap().unwrap();
    assert_eq!(latest.secrets[&key("password")], value("one"));
    assert_eq!(latest.restored_from, Some(revision(2)));
    assert!(vm.bundle(&bundle("myapp")).await.is_err());

    assert!(matches!(
        f.vault
            .rollback_bundle(&bundle("nothing"), revision(1), &NewRecipients::Refuse)
            .await,
        Err(Error::BundleNotFound(_))
    ));
}
