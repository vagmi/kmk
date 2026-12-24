use std::{
    cell::RefCell,
    io::{self, IsTerminal, Write},
    path::Path,
    process::ExitCode,
};

use anyhow::{Result, bail};
use futures::{StreamExt, stream};
use kamukkam_core::{
    Bundle, BundleName, Error, NewRecipients, Revision, Secrets, Vault, WriteOutcome,
};

use crate::{
    Recipients, SecretCommand, SecretPath, Source, config, dotenv, input, message, project,
};

pub const PARALLEL_READS: usize = 8;

pub async fn run(command: SecretCommand) -> Result<ExitCode> {
    match command {
        SecretCommand::Set {
            path,
            source,
            recipients,
        } => set(path, source, recipients).await,
        SecretCommand::Import {
            file,
            bundle,
            recipients,
        } => import(&file, bundle, recipients).await,
        SecretCommand::Get { path } => get(path).await,
        SecretCommand::Delete { path, recipients } => delete(path, recipients).await,
        SecretCommand::List { bundle } => list(bundle).await,
        SecretCommand::Versions { bundle, limit } => {
            versions(project::bundle_or_default(bundle)?, limit).await
        }
        SecretCommand::Rollback {
            bundle,
            to,
            recipients,
        } => rollback(project::bundle_or_default(bundle)?, to, recipients).await,
        SecretCommand::Reencrypt { bundle, .. } => reencrypt(bundle).await,
    }
}

async fn set(path: SecretPath, source: Source, recipients: Recipients) -> Result<ExitCode> {
    let bundle = project::bundle_or_default(path.bundle)?;
    // Anything else is probably the value itself. It is not repeated here, to
    // keep it out of logs.
    if source.dash.as_deref().is_some_and(|dash| dash != "-") {
        bail!(
            "a value on the command line would stay in your shell history; leave it out to be asked, or pipe it in: pbpaste | kamukkam secret set {} -",
            path.key
        );
    }
    // Open the store first, so that a setup problem shows before the prompt.
    let vault = config::session().await?.vault;
    let value = match source {
        Source { stdin: true, .. } | Source { dash: Some(_), .. } => {
            let value = input::read_stdin()?;
            // Usually from `echo`, or from copying a whole line.
            if let Some(line) = value.expose().strip_suffix(b"\n")
                && !line.contains(&b'\n')
            {
                eprintln!("note: the value ends with a newline, which was kept");
            }
            value
        }
        Source {
            file: Some(file), ..
        } => input::read_file(&file)?,
        _ => input::prompt_secret(&format!("{bundle}/{}", path.key))?,
    };
    let outcome = with_approval(&vault, &bundle, &recipients, async |approval| {
        vault
            .update_bundle(&bundle, approval, |secrets| {
                secrets.insert(path.key.clone(), value.clone());
                Ok(())
            })
            .await
    })
    .await?;
    report(&bundle, &outcome);
    Ok(ExitCode::SUCCESS)
}

async fn import(
    file: &Path,
    bundle: Option<BundleName>,
    recipients: Recipients,
) -> Result<ExitCode> {
    let name = project::bundle_or_default(bundle)?;
    let vault = config::session().await?.vault;
    let text = input::read_text(file)?;
    let parsed =
        dotenv::parse(&text).map_err(|error| anyhow::anyhow!("{}, {error}", file.display()))?;
    for warning in &parsed.warnings {
        eprintln!("warning: {warning}");
    }
    if parsed.values.is_empty() {
        bail!("{} has no variables with a value", file.display());
    }
    // What the write that succeeded started from, and what it made of it.
    let change = RefCell::new((Secrets::new(), Secrets::new()));
    let outcome = with_approval(&vault, &name, &recipients, async |approval| {
        vault
            .update_bundle(&name, approval, |secrets| {
                let before = secrets.clone();
                secrets.extend(parsed.values.clone());
                change.replace((before, secrets.clone()));
                Ok(())
            })
            .await
    })
    .await?;
    report(&name, &outcome);
    let (before, after) = change.into_inner();
    print_differences(&before, &after);
    Ok(ExitCode::SUCCESS)
}

async fn get(path: SecretPath) -> Result<ExitCode> {
    let name = project::bundle_or_default(path.bundle)?;
    let vault = config::session().await?.vault;
    let bundle = read(&vault, &name).await?;
    let Some(value) = bundle.secrets.get(&path.key) else {
        return Err(Error::KeyNotFound {
            bundle: name,
            key: path.key,
        }
        .into());
    };
    let mut out = io::stdout().lock();
    out.write_all(value.expose())?;
    // Only for people. Pipes and files get the exact value.
    if out.is_terminal() {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}

async fn delete(path: SecretPath, recipients: Recipients) -> Result<ExitCode> {
    let bundle = project::bundle_or_default(path.bundle)?;
    let vault = config::session().await?.vault;
    let outcome = with_approval(&vault, &bundle, &recipients, async |approval| {
        vault
            .update_bundle(&bundle, approval, |secrets| {
                match secrets.remove(&path.key) {
                    Some(_) => Ok(()),
                    None => Err(Error::KeyNotFound {
                        bundle: bundle.clone(),
                        key: path.key.clone(),
                    }),
                }
            })
            .await
    })
    .await?;
    report(&bundle, &outcome);
    eprintln!("Earlier revisions still contain the value.");
    Ok(ExitCode::SUCCESS)
}

async fn list(only: Option<BundleName>) -> Result<ExitCode> {
    let vault = config::session().await?.vault;
    if let Some(name) = only {
        print_keys(&name, &read(&vault, &name).await?);
        return Ok(ExitCode::SUCCESS);
    }
    let registry = vault.registry().await?;
    let scope = &registry.find_active(vault.public())?.1.scope;
    let names: Vec<_> = vault
        .bundle_names()
        .await?
        .into_iter()
        .filter(|name| scope.includes(name))
        .collect();
    let vault = &vault;
    let mut bundles = stream::iter(&names)
        .map(|name| async move { (name, vault.bundle(name).await) })
        .buffered(PARALLEL_READS);
    let mut code = ExitCode::SUCCESS;
    while let Some((name, result)) = bundles.next().await {
        match result {
            Ok(Some(bundle)) => print_keys(name, &bundle),
            Ok(None) => {}
            // One bad bundle should not hide the others.
            Err(error) => {
                eprintln!("error: {name}: {}", message::describe(&error.into()));
                code = ExitCode::FAILURE;
            }
        }
    }
    Ok(code)
}

fn print_keys(name: &BundleName, bundle: &Bundle) {
    for key in bundle.secrets.keys() {
        println!("{name}/{key}");
    }
}

async fn versions(name: BundleName, limit: usize) -> Result<ExitCode> {
    let vault = config::session().await?.vault;
    let mut revisions = vault.revisions(&name).await?;
    if revisions.is_empty() {
        return Err(Error::BundleNotFound(name).into());
    }
    revisions.reverse();
    let hidden = revisions.len().saturating_sub(limit);
    revisions.truncate(limit);

    let (vault, name) = (&vault, &name);
    let mut rows = stream::iter(&revisions)
        .map(|info| async move { (info, vault.bundle_at(name, info.revision).await) })
        .buffered(PARALLEL_READS);
    println!("{:<10}{:<22}NOTES", "REVISION", "WRITTEN");
    while let Some((info, result)) = rows.next().await {
        let notes = match result {
            Ok(bundle) => match bundle.restored_from {
                Some(from) => format!("{}, restored from {from}", bundle.updated_by),
                None => bundle.updated_by.to_string(),
            },
            Err(Error::NotARecipient { .. }) => "(not readable by this identity)".to_owned(),
            Err(error) => format!("({})", message::describe(&error.into())),
        };
        println!(
            "{:<10}{:<22}{notes}",
            info.revision.get(),
            info.written_at.format("%Y-%m-%d %H:%M:%SZ").to_string(),
        );
    }
    if hidden > 0 {
        eprintln!("{hidden} older revisions not shown; use --limit to see more.");
    }
    Ok(ExitCode::SUCCESS)
}

async fn rollback(name: BundleName, to: Revision, recipients: Recipients) -> Result<ExitCode> {
    let vault = config::session().await?.vault;
    // The newest revision may be the damaged one, so it is only used for the summary.
    let before = vault.bundle(&name).await.ok().flatten();
    let outcome = with_approval(&vault, &name, &recipients, async |approval| {
        vault.rollback_bundle(&name, to, approval).await
    })
    .await?;
    report(&name, &outcome);
    if let Some(before) = before {
        let restored = vault.bundle_at(&name, outcome.revision).await?;
        print_differences(&before.secrets, &restored.secrets);
    }
    eprintln!("Any credentials rotated since revision {to} are back to their old values.");
    Ok(ExitCode::SUCCESS)
}

fn print_differences(before: &Secrets, after: &Secrets) {
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        eprintln!("  removed  {key}");
    }
    for (key, value) in after {
        match before.get(key) {
            None => eprintln!("  added    {key}"),
            Some(old) if old != value => eprintln!("  changed  {key}"),
            Some(_) => {}
        }
    }
}

async fn reencrypt(only: Option<BundleName>) -> Result<ExitCode> {
    let vault = config::session().await?.vault;
    let names = match only {
        Some(name) => vec![name],
        None => {
            let registry = vault.registry().await?;
            let scope = &registry.find_active(vault.public())?.1.scope;
            let mut names = vault.bundle_names().await?;
            names.retain(|name| scope.includes(name));
            names
        }
    };
    let mut code = ExitCode::SUCCESS;
    for name in names {
        match vault.reencrypt_bundle(&name).await {
            Ok(outcome) => report(&name, &outcome),
            Err(error) => {
                eprintln!("error: {name}: {}", message::describe(&error.into()));
                code = ExitCode::FAILURE;
            }
        }
    }
    Ok(code)
}

async fn read(vault: &Vault, name: &BundleName) -> Result<Bundle> {
    vault
        .bundle(name)
        .await?
        .ok_or_else(|| Error::BundleNotFound(name.clone()).into())
}

/// Runs a write. If it would give new identities access, asks, then tries again
/// with approval for exactly the ones shown.
async fn with_approval(
    vault: &Vault,
    name: &BundleName,
    recipients: &Recipients,
    write: impl AsyncFn(&NewRecipients) -> kamukkam_core::Result<WriteOutcome>,
) -> Result<WriteOutcome> {
    if recipients.allow_new_recipients {
        return Ok(write(&NewRecipients::AllowAny).await?);
    }
    let labels = match write(&NewRecipients::Refuse).await {
        Err(Error::NewRecipients(labels)) if input::can_ask() => labels,
        result => return Ok(result?),
    };
    let registry = vault.registry().await?;
    let mut approved = std::collections::BTreeSet::new();
    eprintln!("This will also give these identities access to {name}:");
    for (label, identity) in registry.recipients_of(name) {
        if labels.contains(&label) {
            let entry = &registry.identities[&label];
            let fingerprint = identity.fingerprint();
            eprintln!("  {label}, added by {}  {fingerprint}", entry.added_by);
            approved.insert(fingerprint);
        }
    }
    if !input::confirm("Continue?")? {
        bail!("nothing was changed");
    }
    Ok(write(&NewRecipients::Approve(approved)).await?)
}

fn report(name: &BundleName, outcome: &WriteOutcome) {
    if outcome.changed {
        eprintln!("{name} is now at revision {}", outcome.revision);
    } else {
        eprintln!("{name} is unchanged, at revision {}", outcome.revision);
    }
    for label in &outcome.pending_recipients {
        eprintln!(
            "{label} was just added and cannot read {name} yet; run `kamukkam secret reencrypt {name}`"
        );
    }
}
