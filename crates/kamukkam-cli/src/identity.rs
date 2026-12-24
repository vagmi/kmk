use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use futures::{StreamExt, stream};
use kamukkam_core::{
    Anchor, BundleName, Fingerprint, IdentityKey, IdentityStatus, Label, PublicIdentity, Scope,
    StoreUrl, Vault, WriteOutcome,
};

use crate::{
    IdentityCommand,
    config::{self, Locations, StoreSource},
    input, message,
    project::{FILE_NAME, Project},
    secret::PARALLEL_READS,
};

/// Bundles are independent, so several can be re-encrypted at once.
const PARALLEL_WRITES: usize = 4;

pub async fn run(command: IdentityCommand) -> Result<ExitCode> {
    match command {
        IdentityCommand::Keygen {
            label,
            output: Some(output),
            ..
        } => keygen_to(label, &output),
        IdentityCommand::Keygen { label, store, .. } => keygen_here(label, store.url()?),
        IdentityCommand::Show { public } => show(public).await,
        IdentityCommand::Trust { code } => trust(code).await,
        IdentityCommand::List => list().await,
        IdentityCommand::Add {
            label,
            pubkey_file,
            scope,
            fingerprint,
        } => add(label, &pubkey_file, scope, fingerprint).await,
        IdentityCommand::Remove { label, yes } => remove(label, yes).await,
    }
}

fn keygen_here(label: Label, store: Option<StoreUrl>) -> Result<ExitCode> {
    let locations = Locations::find()?;
    if locations.load()?.is_some() {
        // One identity can be a member of any number of stores.
        bail!(
            "this machine already has an identity; to join another store, send the output of `kmk identity show --public` to someone who has access"
        );
    }
    let store = match (store, Project::find()?) {
        (Some(store), _) => store,
        (None, Some(project)) => project.store,
        (None, None) => {
            bail!("there is no kamukkam.toml here; pass --store, or --output for a separate key")
        }
    };
    let path = locations.new_identity_file();
    // A key without settings is from an attempt that was interrupted.
    let key = match config::read_identity(&path)? {
        Some(key) => key,
        None => {
            let key = IdentityKey::generate();
            config::write_identity(&path, &key)?;
            key
        }
    };
    let public = config::write_public(&path, &key)?;
    let settings = config::settings(&store, &label, &path)?;
    config::write_config(&locations.config, &settings)?;
    describe_new_key(&label, &key, &path, &public);
    if Project::find()?.is_some() {
        println!("Then get the updated {FILE_NAME} here, for example with `git pull`.");
    } else {
        println!("Then run `kmk identity trust` here, with the code it prints.");
    }
    Ok(ExitCode::SUCCESS)
}

fn keygen_to(label: Label, output: &Path) -> Result<ExitCode> {
    let key = IdentityKey::generate();
    config::write_identity(output, &key)?;
    let public = config::write_public(output, &key)?;
    describe_new_key(&label, &key, output, &public);
    Ok(ExitCode::SUCCESS)
}

fn describe_new_key(label: &Label, key: &IdentityKey, path: &Path, public: &Path) {
    println!("Identity:        {label}");
    println!("Fingerprint:     {}", key.public().fingerprint());
    println!("Private key:     {}", path.display());
    println!("Public identity: {}", public.display());
    println!();
    println!("Copy the public identity to a machine that already has access, and run there:");
    println!("  kmk identity add --label {label} --pubkey-file <file> --scope <bundles>");
}

async fn show(public: bool) -> Result<ExitCode> {
    let session = config::session_without_trust().await?;
    let identity = session.vault.public();
    if public {
        println!("{identity}");
        return Ok(ExitCode::SUCCESS);
    }
    println!("Store:       {}", session.store);
    println!("Fingerprint: {}", identity.fingerprint());
    match session.vault.anchor() {
        Ok(code) => println!("Trust code:  {code}"),
        Err(_) => println!("Trust code:  none; this machine does not trust the store yet"),
    }
    println!("To print the public identity for a teammate, add --public.");
    Ok(ExitCode::SUCCESS)
}

async fn trust(code: Anchor) -> Result<ExitCode> {
    let session = config::session_without_trust().await?;
    let registry = session.vault.trust(&code).await?;
    let (label, entry) = registry.find_active(session.vault.public())?;
    println!("This machine now trusts {}", session.store);
    println!("Identity: {label}, scope {}", entry.scope);
    Ok(ExitCode::SUCCESS)
}

async fn list() -> Result<ExitCode> {
    let vault = config::session().await?.vault;
    let registry = vault.registry().await?;
    let width = registry
        .identities
        .keys()
        .map(|label| label.as_str().len())
        .max()
        .unwrap_or(0)
        .max("IDENTITY".len());
    println!("{:<width$}  STATUS   ADDED       SCOPE", "IDENTITY");
    for (label, entry) in &registry.identities {
        let status = match entry.status {
            IdentityStatus::Active => "active",
            IdentityStatus::Revoked => "revoked",
        };
        let own = if entry.identity() == *vault.public() {
            "  (this identity)"
        } else {
            ""
        };
        println!(
            "{:<width$}  {status:<7}  {}  {}{own}",
            label.as_str(),
            entry.added_at.format("%Y-%m-%d"),
            entry.scope,
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn add(
    label: Label,
    file: &Path,
    scope: Scope,
    expected: Option<String>,
) -> Result<ExitCode> {
    let mut session = config::session().await?;
    let vault = &session.vault;
    let identity = read_public(file)?;
    let fingerprint = identity.fingerprint();
    match expected {
        Some(expected) if Fingerprint::from(expected.clone()) == fingerprint => {}
        Some(expected) => {
            bail!("the fingerprint is {fingerprint}, not {expected}; nothing was changed")
        }
        None => {
            if !input::can_ask() {
                bail!("there is no terminal to confirm the fingerprint; use --fingerprint");
            }
            eprintln!("Identity:    {label}");
            eprintln!("Scope:       {scope}");
            eprintln!("Fingerprint: {fingerprint}");
            if !input::confirm("Is this the fingerprint its owner sees?")? {
                bail!("nothing was changed");
            }
        }
    }

    let registry = vault.add_identity(&label, &identity, &scope).await?;
    let entry = &registry.identities[&label];
    println!("{label} is registered, with scope {}", entry.scope);
    let names = bundles_in(vault, &entry.scope).await?;
    if let Scope::Bundles(wanted) = &scope {
        for name in wanted.iter().filter(|name| !names.contains(name)) {
            println!("{name} does not exist yet; {label} will have access once it does");
        }
    }
    let complete = for_each_bundle(&names, async |name| vault.reencrypt_bundle(name).await).await;

    // Printed even if a bundle failed. The registration itself is complete.
    let code = vault.anchor()?;
    println!();
    println!("Trust code: {code}");
    if update_project(&mut session.source, &code) {
        println!(
            "It is now in {FILE_NAME}. Commit and push that file, and {label} can pull it and"
        );
        println!("start. Only a machine without the project needs `kmk identity trust <code>`.");
    } else {
        println!("On a new machine, run `kmk identity trust` with this code. Send it by a");
        println!("route you trust. For a recovery key, store the code with the key.");
    }
    if !complete {
        eprintln!("Some bundles were not re-encrypted. Run the same command again to finish.");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

async fn remove(label: Label, yes: bool) -> Result<ExitCode> {
    let mut session = config::session().await?;
    let vault = &session.vault;
    if !yes {
        if !input::can_ask() {
            bail!("there is no terminal to confirm this; use --yes");
        }
        let question = format!("Permanently remove the access of {label}?");
        if !input::confirm(&question)? {
            bail!("nothing was changed");
        }
    }
    let registry = vault.revoke_identity(&label).await?;
    let entry = &registry.identities[&label];
    println!("{label} is revoked");
    let names = bundles_in(vault, &entry.scope).await?;
    let complete = for_each_bundle(&names, async |name| {
        vault.reencrypt_after_removal(name, entry).await
    })
    .await;

    println!();
    println!("Now remove its access to the bucket. Until then it can still read old revisions.");
    let mut known = Known::default();
    for name in &names {
        known.add(vault, name, &label).await;
    }
    known.print();
    // New machines will then refuse a store from before the removal.
    if update_project(&mut session.source, &vault.anchor()?) {
        println!("{FILE_NAME} has a new trust code. Commit and push it.");
    }
    if !complete {
        eprintln!("Some bundles were not re-encrypted. Run the same command again to finish.");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

/// What a removed identity has been able to read.
#[derive(Default)]
struct Known {
    /// Still in use with a value it could read.
    current: Vec<String>,
    /// Deleted or rolled back since, but perhaps still valid elsewhere.
    past: BTreeSet<String>,
    unchecked: Vec<String>,
}

impl Known {
    async fn add(&mut self, vault: &Vault, name: &BundleName, label: &Label) {
        let (Ok(revisions), Ok(Some(newest))) =
            (vault.revisions(name).await, vault.bundle(name).await)
        else {
            self.unchecked.push(name.to_string());
            return;
        };
        let mut revisions = stream::iter(&revisions)
            .map(|info| vault.bundle_at(name, info.revision))
            .buffered(PARALLEL_READS);
        let mut current = BTreeSet::new();
        let mut complete = true;
        while let Some(result) = revisions.next().await {
            let Ok(bundle) = result else {
                complete = false;
                continue;
            };
            if !bundle.recipients.iter().any(|r| r.label == *label) {
                continue;
            }
            for (key, value) in &bundle.secrets {
                match newest.secrets.get(key) {
                    Some(now) if now == value => {
                        current.insert(format!("{name}/{key}"));
                    }
                    Some(_) => {}
                    None => {
                        self.past.insert(format!("{name}/{key}"));
                    }
                }
            }
        }
        self.current.extend(current);
        if !complete {
            self.unchecked.push(name.to_string());
        }
    }

    fn print(&self) {
        if !self.current.is_empty() {
            println!("It may have copies of these secrets. Change them where they are used:");
            for path in &self.current {
                println!("  {path}");
            }
        }
        if !self.past.is_empty() {
            println!("It could also read these, which are no longer here. Cancel any still valid:");
            for path in &self.past {
                println!("  {path}");
            }
        }
        if !self.unchecked.is_empty() {
            println!(
                "Some old revisions could not be checked, so there may be more in: {}",
                self.unchecked.join(", ")
            );
        }
    }
}

/// Puts the trust code in the project's file, if this store came from one.
/// Returns whether the file now has it.
fn update_project(source: &mut StoreSource, code: &Anchor) -> bool {
    let StoreSource::Project(project) = source else {
        return false;
    };
    match project.record_trust(code) {
        Ok(_) => true,
        // The change to the store is complete, so this is not a failure.
        Err(error) => {
            eprintln!("warning: {}", message::describe(&error));
            false
        }
    }
}

fn read_public(file: &Path) -> Result<PublicIdentity> {
    // Far more than a public identity needs.
    const LIMIT: u64 = 64 * 1024;
    let mut text = String::new();
    if file == Path::new("-") {
        io::stdin().lock().take(LIMIT).read_to_string(&mut text)
    } else {
        fs::File::open(file).and_then(|f| f.take(LIMIT).read_to_string(&mut text))
    }
    .with_context(|| format!("cannot read {}", file.display()))?;
    text.parse()
        .with_context(|| format!("{} is not a public identity", file.display()))
}

async fn bundles_in(vault: &Vault, scope: &Scope) -> Result<Vec<BundleName>> {
    let mut names = vault.bundle_names().await?;
    names.retain(|name| scope.includes(name));
    Ok(names)
}

/// Returns whether every bundle succeeded.
async fn for_each_bundle(
    names: &[BundleName],
    work: impl AsyncFn(&BundleName) -> kamukkam_core::Result<WriteOutcome>,
) -> bool {
    let work = &work;
    let mut results = stream::iter(names)
        .map(|name| async move { (name, work(name).await) })
        .buffered(PARALLEL_WRITES);
    let mut complete = true;
    while let Some((name, result)) = results.next().await {
        match result {
            Ok(outcome) if outcome.changed => {
                println!("Re-encrypted {name}, now at revision {}", outcome.revision);
            }
            Ok(_) => {}
            Err(error) => {
                complete = false;
                eprintln!("error: {name}: {}", message::describe(&error.into()));
            }
        }
    }
    complete
}
