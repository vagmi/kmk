use std::{env, process::ExitCode};

use anyhow::{Context, Result, bail};
use futures::{StreamExt, stream};
use kamukkam_core::{Error, IdentityKey, Label, StoreUrl};

use crate::{
    config::{self, Config, Locations},
    message,
};

pub async fn init(store: StoreUrl, label: Label) -> Result<ExitCode> {
    let locations = Locations::find()?;
    let existing = locations.load()?;
    if let Some(config) = &existing
        && config.store.parse::<StoreUrl>().ok().as_ref() != Some(&store)
    {
        bail!(
            "{} is already set up for {}; use KAMUKKAM_CONFIG to keep a second configuration",
            locations.config.display(),
            config.store
        );
    }

    // The key is saved before the store refers to it, so that an interruption
    // cannot leave a store that nobody can open. Rerunning continues from there.
    let path = locations.new_identity_file();
    let key = match config::read_identity(&path)? {
        Some(key) => key,
        None => {
            let key = IdentityKey::generate();
            config::write_identity(&path, &key)?;
            key
        }
    };

    if let Some(directory) = store.directory() {
        config::create_private_directory(directory)?;
    }
    let vault = locations.vault(&store, key)?;
    let label = match vault.init(label.clone()).await {
        Ok(_) => label,
        // Ours, from an earlier attempt that stopped before saving its settings.
        Err(Error::AlreadyInitialised) if existing.is_none() => {
            let registry = vault.registry().await.map_err(|error| match error {
                Error::NotTrusted | Error::NotARecipient { .. } => Error::AlreadyInitialised,
                other => other,
            })?;
            registry.find_active(vault.public())?.0.clone()
        }
        Err(error) => return Err(error.into()),
    };

    let config = Config {
        store: store.to_string(),
        label: label.clone(),
        identity_file: std::path::absolute(&path)?
            .to_str()
            .context("the identity file path is not valid text")?
            .to_owned(),
    };
    config::write_config(&locations.config, &config)?;

    println!("Created a store at {store}");
    println!("Identity:      {label}");
    println!("Fingerprint:   {}", vault.public().fingerprint());
    println!("Private key:   {}", path.display());
    println!("Configuration: {}", locations.config.display());
    println!();
    println!("This key is the only way to read the store. Keep a backup of it offline.");
    Ok(ExitCode::SUCCESS)
}

pub async fn status() -> Result<ExitCode> {
    let session = config::session()?;
    let vault = &session.vault;
    println!("Store:       {}", session.store);
    if env::var_os("KAMUKKAM_STORE").is_some_and(|v| !v.is_empty()) {
        println!("             (from KAMUKKAM_STORE)");
    }
    println!("Fingerprint: {}", vault.public().fingerprint());

    let registry = vault.registry().await?;
    let (label, entry) = registry.find_active(vault.public())?;
    println!("Identity:    {label}, scope {}", entry.scope);
    println!(
        "Registry:    revision {}, {} active identities",
        registry.revision,
        registry.active().count()
    );

    let names: Vec<_> = vault
        .bundle_names()
        .await?
        .into_iter()
        .filter(|name| entry.scope.includes(name))
        .collect();
    println!("Bundles:     {} in scope", names.len());

    let bundles: Vec<_> = stream::iter(&names)
        .map(|name| async move { (name, vault.bundle(name).await) })
        .buffered(crate::secret::PARALLEL_READS)
        .collect()
        .await;
    // Read again, in case an identity was added while the bundles were read.
    let registry = vault.registry().await?;
    let mut healthy = true;
    let mut drifted = false;
    for (name, result) in bundles {
        match result {
            Ok(Some(bundle)) => {
                let drift = bundle.drift(&registry);
                if drift.is_empty() {
                    continue;
                }
                healthy = false;
                drifted = true;
                for label in drift.missing {
                    println!("  {name}: {label} should have access but does not");
                }
                for label in drift.extra {
                    println!("  {name}: {label} still has access but should not");
                }
            }
            Ok(None) => {}
            Err(error) => {
                healthy = false;
                println!("  {name}: {}", message::describe(&error.into()));
            }
        }
    }
    if healthy {
        println!("Everything is in order.");
        Ok(ExitCode::SUCCESS)
    } else {
        if drifted {
            println!("Run `kamukkam secret reencrypt --all` to correct access.");
        }
        Ok(ExitCode::FAILURE)
    }
}
