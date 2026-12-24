use std::process::ExitCode;

use anyhow::{Result, bail};
use futures::{StreamExt, stream};
use kamukkam_core::{BundleName, Error, IdentityKey, Label, StoreUrl};

use crate::{
    config::{self, Locations, StoreSource},
    environment, message,
    project::Project,
};

pub async fn init(
    store: Option<StoreUrl>,
    label: Label,
    bundle: Option<BundleName>,
) -> Result<ExitCode> {
    let (store, project) = match (store, bundle) {
        (Some(store), Some(bundle)) => {
            let project = Project::prepare(&store, &bundle)?;
            (store, Some(project))
        }
        (Some(store), None) => (store, None),
        (None, None) => match Project::find()? {
            Some(project) => (project.store.clone(), Some(project)),
            None => {
                bail!("there is no kamukkam.toml here; pass --store and --bundle to create one")
            }
        },
        (None, Some(_)) => bail!("--bundle also needs --store"),
    };
    let locations = Locations::find()?;
    let existing = locations.load()?;
    // A project names its own store, so this machine's settings can stay as they are.
    if project.is_none()
        && let Some(config) = &existing
        && config.store().ok().as_ref() != Some(&store)
    {
        bail!(
            "{} is already set up for {}; pass --bundle to create a project with its own store",
            locations.config.display(),
            config.store()?
        );
    }

    // The key is saved before the store refers to it, so that an interruption
    // cannot leave a store that nobody can open. Rerunning continues from there.
    let path = match &existing {
        Some(config) => locations.identity_file(config)?,
        None => locations.new_identity_file(),
    };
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
    let vault = locations.vault(&store, key).await?;
    let (label, created) = match vault.init(label.clone()).await {
        Ok(_) => (label, true),
        // Ours, from an earlier attempt that stopped before saving its settings.
        Err(Error::AlreadyInitialised) if existing.is_none() || project.is_some() => {
            let registry = vault.registry().await.map_err(|error| match error {
                Error::NotTrusted | Error::NotARecipient { .. } => Error::AlreadyInitialised,
                other => other,
            })?;
            (registry.find_active(vault.public())?.0.clone(), false)
        }
        Err(error) => return Err(error.into()),
    };

    if existing.is_none() {
        let settings = config::settings(&store, &label, &path)?;
        config::write_config(&locations.config, &settings)?;
    }
    let mut project = project;
    let mut project_changed = false;
    if let Some(project) = &mut project {
        let code = vault.anchor()?;
        project_changed = if created {
            project.replace_trust(&code)?;
            true
        } else {
            project.record_trust(&code)?
        };
        // Whoever creates a project does not need to be asked about it.
        environment::allow_project(&locations, project)?;
    }

    if created {
        println!("Created a store at {store}");
    } else {
        println!("This machine already has access to the store at {store}");
    }
    println!("Identity:      {label}");
    println!("Fingerprint:   {}", vault.public().fingerprint());
    println!("Private key:   {}", path.display());
    println!("Configuration: {}", locations.config.display());
    if let Some(project) = &project {
        println!("Project:       {}", project.path.display());
        if project_changed {
            println!();
            println!("It says where the secrets are, and holds none itself. Commit it:");
            println!();
            for line in project.text.lines() {
                println!("  {line}");
            }
        }
    }
    if created {
        println!();
        println!("This key is the only way to read the store. Add a recovery key now:");
        println!("  kmk identity keygen --label recovery --output ~/recovery.key");
        println!(
            "  kmk identity add --label recovery --pubkey-file ~/recovery.key.pub --scope '*'"
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn status() -> Result<ExitCode> {
    let session = config::session().await?;
    let vault = &session.vault;
    println!("Store:       {}", session.store);
    match &session.source {
        StoreSource::Environment => println!("             (from KAMUKKAM_STORE)"),
        StoreSource::Project(project) => {
            println!("             (from {})", project.path.display());
        }
        StoreSource::Settings => {}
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
            println!("Run `kmk secret reencrypt --all` to correct access.");
        }
        Ok(ExitCode::FAILURE)
    }
}
