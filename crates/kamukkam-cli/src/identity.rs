use std::{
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
    config::{self, Locations},
    input, message,
    secret::PARALLEL_READS,
};

/// Bundles are independent, so several can be re-encrypted at once.
const PARALLEL_WRITES: usize = 4;

pub async fn run(command: IdentityCommand) -> Result<ExitCode> {
    match command {
        IdentityCommand::Keygen {
            label,
            store: Some(store),
            ..
        } => keygen_here(label, store),
        IdentityCommand::Keygen {
            label,
            output: Some(output),
            ..
        } => keygen_to(label, &output),
        // clap requires one or the other.
        IdentityCommand::Keygen { .. } => bail!("pass --store or --output"),
        IdentityCommand::Show { public } => show(public),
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

fn keygen_here(label: Label, store: StoreUrl) -> Result<ExitCode> {
    let locations = Locations::find()?;
    if locations.load()?.is_some() {
        bail!(
            "this machine already has an identity, set up in {}; see `kamukkam identity show`",
            locations.config.display()
        );
    }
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
    println!("Then run `kamukkam identity trust` here, with the code it prints.");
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
    println!("  kamukkam identity add --label {label} --pubkey-file <file> --scope <bundles>");
}

fn show(public: bool) -> Result<ExitCode> {
    let session = config::session()?;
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
    println!("Public identity:");
    println!("{identity}");
    Ok(ExitCode::SUCCESS)
}

async fn trust(code: Anchor) -> Result<ExitCode> {
    let session = config::session()?;
    let registry = session.vault.trust(&code).await?;
    let (label, entry) = registry.find_active(session.vault.public())?;
    println!("This machine now trusts {}", session.store);
    println!("Identity: {label}, scope {}", entry.scope);
    Ok(ExitCode::SUCCESS)
}

async fn list() -> Result<ExitCode> {
    let vault = config::session()?.vault;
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
    let vault = config::session()?.vault;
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
            if !input::confirm("Is this the fingerprint shown on the other machine?")? {
                bail!("nothing was changed");
            }
        }
    }

    let registry = vault.add_identity(&label, &identity, &scope).await?;
    let entry = &registry.identities[&label];
    println!("{label} is registered, with scope {}", entry.scope);
    let names = bundles_in(&vault, &entry.scope).await?;
    if let Scope::Bundles(wanted) = &scope {
        for name in wanted.iter().filter(|name| !names.contains(name)) {
            println!("{name} does not exist yet; {label} will have access once it does");
        }
    }
    let complete = for_each_bundle(&names, async |name| vault.reencrypt_bundle(name).await).await;

    // Printed even if a bundle failed. The registration itself is complete.
    println!();
    println!("Trust code: {}", vault.anchor()?);
    println!("On a new machine, run `kamukkam identity trust` with this code. Send it by a");
    println!("route you trust. For a recovery key, store the code with the key.");
    if !complete {
        eprintln!("Some bundles were not re-encrypted. Run the same command again to finish.");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

async fn remove(label: Label, yes: bool) -> Result<ExitCode> {
    let vault = config::session()?.vault;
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
    let names = bundles_in(&vault, &entry.scope).await?;
    let complete = for_each_bundle(&names, async |name| {
        vault.reencrypt_after_removal(name, entry).await
    })
    .await;

    let bundles: Vec<_> = stream::iter(&names)
        .map(|name| async { vault.bundle(name).await })
        .buffered(PARALLEL_READS)
        .collect()
        .await;
    println!();
    println!("Now remove its access to the bucket. Until then it can still read old revisions.");
    println!("It may have copies of these secrets. Change them where they are used:");
    for bundle in bundles.into_iter().flatten().flatten() {
        for key in bundle.secrets.keys() {
            println!("  {}/{key}", bundle.bundle);
        }
    }
    if !complete {
        eprintln!("Some bundles were not re-encrypted. Run the same command again to finish.");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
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
