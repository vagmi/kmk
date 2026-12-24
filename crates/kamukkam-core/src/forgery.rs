//! Attackers who hold some keys and can write anything to the bucket.
//!
//! These tests build and sign payloads directly, because the public API refuses
//! to make them. A modified client would have no such scruples.

use std::{collections::BTreeMap, sync::Arc};

use chrono::Utc;
use object_store::{ObjectStore, ObjectStoreExt, memory::InMemory, path::Path};

use crate::{
    model::{Payload, StoreId},
    vault::seal,
    *,
};

struct World {
    store: Arc<dyn ObjectStore>,
    dev: IdentityKey,
    /// Scope `myapp` only.
    vm: IdentityKey,
    vault: Vault,
}

fn label(name: &str) -> Label {
    name.parse().unwrap()
}

fn name(name: &str) -> BundleName {
    name.parse().unwrap()
}

fn only(names: &[&str]) -> Scope {
    Scope::Bundles(names.iter().map(|n| name(n)).collect())
}

fn revision(number: u32) -> Revision {
    number.try_into().unwrap()
}

fn secrets(text: &str) -> Secrets {
    let value = SecretValue::new(text.as_bytes().to_vec()).unwrap();
    BTreeMap::from([("password".parse().unwrap(), value)])
}

fn open(store: &Arc<dyn ObjectStore>, key: &IdentityKey) -> Vault {
    let witness = Arc::new(MemoryWitness::default());
    Vault::new(store.clone(), Path::from("p"), key.clone(), witness)
}

async fn write(vault: &Vault, bundle: &str, text: &str) -> Result<WriteOutcome> {
    vault
        .update_bundle(&name(bundle), &NewRecipients::AllowAny, |all| {
            *all = secrets(text);
            Ok(())
        })
        .await
}

/// `dev` has full scope and `vm` has `myapp`. Both bundles are at revision 1.
async fn world() -> World {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let (dev, vm) = (IdentityKey::generate(), IdentityKey::generate());
    let vault = open(&store, &dev);
    vault.init(label("dev")).await.unwrap();
    vault
        .add_identity(&label("vm"), &vm.public(), &only(&["myapp"]))
        .await
        .unwrap();
    write(&vault, "myapp", "good").await.unwrap();
    write(&vault, "private", "good").await.unwrap();
    World {
        store,
        dev,
        vm,
        vault,
    }
}

impl World {
    /// Writes a payload at its own path, whatever is there already.
    async fn plant<T: Payload>(&self, payload: &T, signer: &IdentityKey) {
        let everyone = [self.dev.public(), self.vm.public()];
        let bytes = seal(payload, signer, &everyone).unwrap();
        let path = format!("p/{}/{}", payload.stream(), payload.revision().file_name());
        self.store
            .put(&Path::from(path), bytes.into())
            .await
            .unwrap();
    }

    /// The next revision of a bundle, with a hostile value.
    async fn next_bundle(&self, bundle: &str, signer: &str) -> Bundle {
        let mut next = self.vault.bundle(&name(bundle)).await.unwrap().unwrap();
        next.revision = next.revision.next().unwrap();
        next.updated_by = label(signer);
        next.secrets = secrets("evil");
        next
    }

    async fn next_registry(&self, signer: &str) -> Registry {
        let mut next = self.vault.registry().await.unwrap();
        next.revision = next.revision.next().unwrap();
        next.updated_by = label(signer);
        next
    }

    async fn assert_bundle_untrusted(&self, bundle: &str) {
        let error = self.vault.bundle(&name(bundle)).await.unwrap_err();
        assert!(matches!(error, Error::Untrusted { .. }), "{error}");
        // Nor may a write build on it.
        let error = write(&self.vault, bundle, "next").await.unwrap_err();
        assert!(matches!(error, Error::Untrusted { .. }), "{error}");
    }
}

#[tokio::test]
async fn planting_works_when_the_signer_is_allowed() {
    // Otherwise the other tests could pass because the forgeries are malformed.
    let w = world().await;
    w.plant(&w.next_bundle("myapp", "dev").await, &w.dev).await;
    w.plant(&w.next_bundle("private", "dev").await, &w.dev)
        .await;
    for bundle in ["myapp", "private"] {
        let read = w.vault.bundle(&name(bundle)).await.unwrap().unwrap();
        assert_eq!(read.secrets, secrets("evil"));
    }
    let vm_write = w.next_bundle("myapp", "vm").await;
    w.plant(&vm_write, &w.vm).await;
    w.vault.bundle(&name("myapp")).await.unwrap();
    w.plant(&w.next_registry("dev").await, &w.dev).await;
    w.vault.registry().await.unwrap();
}

#[tokio::test]
async fn an_outsider_cannot_forge_a_bundle() {
    let outsider = IdentityKey::generate();
    for claimed in ["dev", "vm", "outsider"] {
        let w = world().await;
        w.plant(&w.next_bundle("myapp", claimed).await, &outsider)
            .await;
        w.assert_bundle_untrusted("myapp").await;
    }
    // A bundle that did not exist before is no different.
    let w = world().await;
    let mut fresh = w.next_bundle("myapp", "dev").await;
    fresh.bundle = name("fresh");
    fresh.revision = Revision::FIRST;
    w.plant(&fresh, &outsider).await;
    w.assert_bundle_untrusted("fresh").await;
}

#[tokio::test]
async fn a_peer_cannot_sign_outside_its_scope_or_as_someone_else() {
    let w = world().await;
    w.plant(&w.next_bundle("private", "vm").await, &w.vm).await;
    w.assert_bundle_untrusted("private").await;
    w.plant(&w.next_bundle("myapp", "dev").await, &w.vm).await;
    w.assert_bundle_untrusted("myapp").await;
}

#[tokio::test]
async fn a_revoked_identity_can_no_longer_sign() {
    let w = world().await;
    let vm_vault = open(&w.store, &w.vm);
    vm_vault.trust(&w.vault.anchor().unwrap()).await.unwrap();
    write(&vm_vault, "myapp", "from vm").await.unwrap();
    w.vault.revoke_identity(&label("vm")).await.unwrap();

    // What it wrote while active is still good, both as latest and as history.
    let latest = w.vault.bundle(&name("myapp")).await.unwrap().unwrap();
    assert_eq!(
        (latest.revision, &latest.updated_by),
        (revision(2), &label("vm"))
    );
    write(&w.vault, "myapp", "after").await.unwrap();
    w.vault
        .bundle_at(&name("myapp"), revision(2))
        .await
        .unwrap();

    w.plant(&w.next_bundle("myapp", "vm").await, &w.vm).await;
    w.assert_bundle_untrusted("myapp").await;
}

#[tokio::test]
async fn rollback_repairs_a_forged_bundle() {
    let w = world().await;
    w.plant(&w.next_bundle("myapp", "dev").await, &w.vm).await;
    w.assert_bundle_untrusted("myapp").await;
    let back = async |to| {
        w.vault
            .rollback_bundle(&name("myapp"), revision(to), &NewRecipients::Refuse)
            .await
    };
    assert!(matches!(back(2).await, Err(Error::Untrusted { .. })));
    back(1).await.unwrap();
    let read = w.vault.bundle(&name("myapp")).await.unwrap().unwrap();
    assert_eq!(
        (read.revision, read.secrets),
        (revision(3), secrets("good"))
    );
}

#[tokio::test]
async fn a_bundle_from_another_store_is_rejected() {
    // The same developer, bundle name and revision number, in two stores.
    let w = world().await;
    let staging = open(&(Arc::new(InMemory::new()) as Arc<dyn ObjectStore>), &w.dev);
    staging.init(label("dev")).await.unwrap();
    write(&staging, "myapp", "one").await.unwrap();
    write(&staging, "myapp", "two").await.unwrap();
    let genuine = staging.bundle(&name("myapp")).await.unwrap().unwrap();
    w.plant(&genuine, &w.dev).await;
    w.assert_bundle_untrusted("myapp").await;
}

#[tokio::test]
async fn forged_registry_changes_are_rejected() {
    type Change = fn(&mut Registry);
    fn new_entry(registry: &Registry, by: &str, scope: Scope) -> IdentityEntry {
        let public = IdentityKey::generate().public();
        IdentityEntry {
            public_key: public.encryption,
            signing_key: public.signing,
            scope,
            added_by: label(by),
            added_at: Utc::now(),
            ..registry.identities[&label("vm")].clone()
        }
    }
    let by_vm: &[(&str, Change)] = &[
        ("widen its own scope", |r| {
            r.identities.get_mut(&label("vm")).unwrap().scope = Scope::All;
        }),
        ("add an identity with a wider scope", |r| {
            let entry = new_entry(r, "vm", Scope::All);
            r.identities.insert(label("new"), entry);
        }),
        ("blame someone else for an identity", |r| {
            let entry = new_entry(r, "dev", only(&["myapp"]));
            r.identities.insert(label("new"), entry);
        }),
        ("revoke an identity with a wider scope", |r| {
            let mut extra = new_entry(r, "vm", only(&["myapp"]));
            extra.scope = Scope::All;
            r.identities.get_mut(&label("dev")).unwrap().status = IdentityStatus::Revoked;
            r.identities.insert(label("new"), extra);
        }),
    ];
    let by_dev: &[(&str, Change)] = &[
        ("replace keys", |r| {
            let entry = new_entry(r, "dev", only(&["myapp"]));
            let vm = r.identities.get_mut(&label("vm")).unwrap();
            vm.signing_key = entry.signing_key;
        }),
        ("delete an identity", |r| {
            r.identities.remove(&label("vm"));
        }),
        ("reduce a scope", |r| {
            r.identities.get_mut(&label("vm")).unwrap().scope = only(&[]);
        }),
        ("move to another store", |r| {
            r.store = StoreId::random().unwrap();
        }),
        ("set a signing limit on an active identity", |r| {
            let vm = r.identities.get_mut(&label("vm")).unwrap();
            vm.signed_until.insert(name("myapp"), Revision::MAX);
        }),
    ];
    for (signer, changes) in [("vm", by_vm), ("dev", by_dev)] {
        for (what, change) in changes {
            let w = world().await;
            let mut next = w.next_registry(signer).await;
            change(&mut next);
            let key = if signer == "vm" { &w.vm } else { &w.dev };
            w.plant(&next, key).await;
            let error = w.vault.registry().await.unwrap_err();
            assert!(matches!(error, Error::Untrusted { .. }), "{what}: {error}");
            // The rejection must not wear off.
            assert!(w.vault.registry().await.is_err(), "{what}");
        }
    }
}

#[tokio::test]
async fn a_registry_must_be_signed_by_who_it_says() {
    let outsider = IdentityKey::generate();
    for (claimed, use_vm) in [("dev", true), ("dev", false), ("outsider", false)] {
        let w = world().await;
        let signer = if use_vm { &w.vm } else { &outsider };
        w.plant(&w.next_registry(claimed).await, signer).await;
        let error = w.vault.registry().await.unwrap_err();
        assert!(matches!(error, Error::Untrusted { .. }), "{error}");
    }
}

#[tokio::test]
async fn a_revoked_identity_cannot_change_the_registry() {
    let w = world().await;
    w.vault.revoke_identity(&label("vm")).await.unwrap();
    // Raising its own limit would let it sign again.
    let mut next = w.next_registry("vm").await;
    let vm = next.identities.get_mut(&label("vm")).unwrap();
    vm.signed_until.insert(name("myapp"), Revision::MAX);
    w.plant(&next, &w.vm).await;
    assert!(matches!(
        w.vault.registry().await,
        Err(Error::Untrusted { .. })
    ));
}

#[tokio::test]
async fn every_registry_in_the_chain_is_checked() {
    // A bad revision hidden behind a good-looking one.
    let w = world().await;
    let mut bad = w.next_registry("vm").await;
    bad.identities.get_mut(&label("vm")).unwrap().scope = Scope::All;
    w.plant(&bad, &w.vm).await;
    let mut after = bad.clone();
    after.revision = bad.revision.next().unwrap();
    w.plant(&after, &w.vm).await;
    assert!(matches!(
        w.vault.registry().await,
        Err(Error::Untrusted { .. })
    ));

    // A gap where the bad revision should be.
    let w = world().await;
    let mut ahead = w.next_registry("dev").await;
    ahead.revision = ahead.revision.next().unwrap();
    w.plant(&ahead, &w.dev).await;
    assert!(w.vault.registry().await.is_err());
}

#[tokio::test]
async fn a_new_machine_rejects_a_replaced_store() {
    // An outsider rebuilds the whole store, naming the VM's real keys.
    let w = world().await;
    let code = w.vault.anchor().unwrap();
    let fake: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let attacker = open(&fake, &IdentityKey::generate());
    attacker.init(label("dev")).await.unwrap();
    attacker
        .add_identity(&label("vm"), &w.vm.public(), &only(&["myapp"]))
        .await
        .unwrap();
    write(&attacker, "myapp", "evil").await.unwrap();

    let vm = open(&fake, &w.vm);
    assert!(matches!(vm.trust(&code).await, Err(Error::AnchorMismatch)));
    assert!(matches!(
        vm.bundle(&name("myapp")).await,
        Err(Error::NotTrusted)
    ));
}

#[tokio::test]
async fn deleting_a_forgery_restores_normal_use() {
    // A forgery must not be remembered as seen, or removing it would look like
    // the store going backwards.
    let w = world().await;
    let bundle = w.next_bundle("myapp", "dev").await;
    w.plant(&bundle, &w.vm).await;
    let registry = w.next_registry("dev").await;
    w.plant(&registry, &w.vm).await;
    assert!(w.vault.registry().await.is_err());
    for path in ["p/registry/00000003.age", "p/bundles/myapp/00000002.age"] {
        assert!(w.vault.bundle(&name("myapp")).await.is_err());
        w.store.delete(&Path::from(path)).await.unwrap();
    }
    let read = w.vault.bundle(&name("myapp")).await.unwrap().unwrap();
    assert_eq!(read.secrets, secrets("good"));
}

#[tokio::test]
async fn removal_repairs_a_late_write_by_the_removed_identity() {
    let w = world().await;
    let registry = w.vault.revoke_identity(&label("vm")).await.unwrap();
    let removed = &registry.identities[&label("vm")];
    w.plant(&w.next_bundle("myapp", "vm").await, &w.vm).await;
    w.assert_bundle_untrusted("myapp").await;

    for _ in 0..2 {
        // Running it twice must not change anything the second time.
        let outcome = w
            .vault
            .reencrypt_after_removal(&name("myapp"), removed)
            .await
            .unwrap();
        assert_eq!(outcome.revision, revision(3));
    }
    let read = w.vault.bundle(&name("myapp")).await.unwrap().unwrap();
    assert_eq!(read.secrets, secrets("good"));
    assert_eq!(read.recipients.len(), 1);
}
