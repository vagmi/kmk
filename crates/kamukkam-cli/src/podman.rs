//! Podman's shell secret driver.
//!
//! Podman keeps its own list of secrets. `sync` registers each key there, with a
//! command that looks up its value, and Podman runs that command when a container
//! needs it. Podman holds a lock meanwhile, so everything except `sync` and
//! `install` must be quick, and must never run Podman.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
};

use anyhow::{Context, Result, bail};
use futures::{StreamExt, stream};
use kamukkam_core::{Bundle, BundleName, Error, KeyName};
use serde::Deserialize;

use crate::{
    PodmanCommand, SecretPath,
    config::{self, Host},
    message,
    offline::{self, Attempt, PATIENCE},
    secret::PARALLEL_READS,
};

/// Marks the registrations that belong to kamukkam. No others are ever changed.
const LABEL: &str = "io.kamukkam.managed";

pub async fn run(command: PodmanCommand) -> Result<ExitCode> {
    match command {
        PodmanCommand::Install => install().await,
        PodmanCommand::Sync => sync().await,
        PodmanCommand::Lookup { path } => lookup(path).await,
        PodmanCommand::Store => {
            // Only a placeholder. Podman expects it to be read.
            io::copy(&mut io::stdin().lock(), &mut io::sink())?;
            Ok(ExitCode::SUCCESS)
        }
        PodmanCommand::List | PodmanCommand::Delete => Ok(ExitCode::SUCCESS),
    }
}

/// Remembers a failure to reach the store, so that the lookups after it do not
/// each wait. Every lookup is a separate process, so this is a file.
struct Backoff {
    marker: PathBuf,
    length: std::time::Duration,
}

impl Backoff {
    fn new(host: &Host) -> Self {
        Self {
            marker: host.cache.join("unreachable"),
            length: host.settings.failure_backoff,
        }
    }

    fn active(&self) -> bool {
        fs::metadata(&self.marker)
            .and_then(|marker| marker.modified())
            .ok()
            // A time in the future is an error here, and does not count.
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age < self.length)
    }

    // This only saves time, so failing to keep it does not matter.
    fn start(&self) {
        if let Some(directory) = self.marker.parent() {
            let _ = config::create_private_directory(directory);
        }
        let _ = fs::write(&self.marker, "");
    }

    fn end(&self) {
        let _ = fs::remove_file(&self.marker);
    }
}

async fn lookup(path: SecretPath) -> Result<ExitCode> {
    let Some(name) = path.bundle else {
        bail!("expected <bundle>/<key>");
    };
    let host = config::host().await?;
    let bundle = current(&host, &name).await?;
    let value = bundle.secrets.get(&path.key).ok_or(Error::KeyNotFound {
        bundle: name,
        key: path.key,
    })?;
    let mut out = io::stdout().lock();
    out.write_all(value.expose())?;
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}

async fn current(host: &Host, name: &BundleName) -> Result<Bundle> {
    let backoff = Backoff::new(host);
    let saved = host.vault.cached_bundle(name).ok().flatten();
    if let Some(saved) = &saved
        && backoff.active()
    {
        offline::warn(saved, "object store: not tried, because it just failed");
        return Ok(saved.clone());
    }
    match offline::bundle(&host.vault, name, host.settings.lookup_timeout).await? {
        Attempt::Done(bundle) => {
            backoff.end();
            Ok(bundle)
        }
        Attempt::Unreachable(reason) => {
            backoff.start();
            let Some(saved) = saved else {
                bail!("{reason}, and there is no saved copy of {name}");
            };
            offline::warn(&saved, &reason);
            Ok(saved)
        }
    }
}

/// What Podman should have.
struct Wanted {
    keys: BTreeSet<(BundleName, KeyName)>,
    /// Bundles that could not be read. What they have registered is left alone.
    unread: BTreeSet<BundleName>,
    /// Whether the store could not be reached, so there may be more.
    offline: bool,
}

async fn wanted(host: &Host) -> Result<Wanted> {
    let vault = &host.vault;
    let backoff = Backoff::new(host);
    let names = async {
        let registry = vault.registry().await?;
        let (_, entry) = registry.find_active(vault.public())?;
        let mut names = vault.bundle_names().await?;
        names.retain(|name| entry.scope.includes(name));
        Ok(names)
    };
    let saved_names = vault.cached_bundle_names().unwrap_or_default();
    let (names, offline) = if saved_names.is_empty() {
        // Nothing to fall back on, so wait for as long as it takes.
        (names.await?, false)
    } else {
        match offline::attempt(names, PATIENCE).await? {
            Attempt::Done(names) => (names, false),
            Attempt::Unreachable(reason) => {
                eprintln!("warning: {reason}");
                backoff.start();
                (saved_names, true)
            }
        }
    };
    if !offline {
        backoff.end();
    }

    // Reading a bundle also saves the copy that lookups fall back on.
    let results: Vec<_> = stream::iter(names)
        .map(|name| async move {
            let result = if offline {
                saved_copy(host, &name, None)
            } else {
                match offline::bundle(vault, &name, PATIENCE).await {
                    Ok(Attempt::Done(bundle)) => Ok(bundle),
                    Ok(Attempt::Unreachable(reason)) => saved_copy(host, &name, Some(&reason)),
                    Err(error) => Err(error),
                }
            };
            (name, result)
        })
        .buffered(PARALLEL_READS)
        .collect()
        .await;

    let mut wanted = Wanted {
        keys: BTreeSet::new(),
        unread: BTreeSet::new(),
        offline,
    };
    for (name, result) in results {
        match result {
            Ok(bundle) => wanted
                .keys
                .extend(bundle.secrets.into_keys().map(|key| (name.clone(), key))),
            Err(error) => {
                eprintln!("error: {name}: {}", message::describe(&error));
                wanted.unread.insert(name);
            }
        }
    }
    Ok(wanted)
}

fn saved_copy(host: &Host, name: &BundleName, reason: Option<&str>) -> Result<Bundle> {
    let reason = reason.unwrap_or("the store cannot be reached");
    let saved = host
        .vault
        .cached_bundle(name)?
        .with_context(|| format!("{reason}, and there is no saved copy"))?;
    offline::warn(&saved, reason);
    Ok(saved)
}

/// A secret as `podman secret inspect` prints it.
#[derive(Deserialize)]
struct Registered {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Spec")]
    spec: Spec,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Spec {
    name: String,
    driver: Driver,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Driver {
    name: String,
    #[serde(default)]
    options: Option<BTreeMap<String, String>>,
}

impl Registered {
    fn is_ours(&self) -> bool {
        let labels = self.spec.labels.as_ref();
        labels.is_some_and(|labels| labels.get(LABEL).is_some_and(|value| value == "true"))
    }

    fn has(&self, options: &BTreeMap<String, String>) -> bool {
        self.spec.driver.name == "shell" && self.spec.driver.options.as_ref() == Some(options)
    }
}

fn podman<S: AsRef<OsStr>>(arguments: impl IntoIterator<Item = S>, input: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("podman")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run podman")?;
    // Podman may stop before reading this. Its exit code says what happened.
    let _ = child
        .stdin
        .take()
        .expect("it is piped")
        .write_all(input.as_bytes());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("podman: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(output.stdout)
}

fn registered() -> Result<Vec<Registered>> {
    let ids = podman(["secret", "ls", "--format", "{{.ID}}"], "")?;
    let ids = String::from_utf8(ids).context("podman printed something unexpected")?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let details = podman(["secret", "inspect"].iter().chain(&ids), "")?;
    serde_json::from_slice(&details).context("podman printed something unexpected")
}

/// The commands Podman runs for one secret.
fn driver_options(program: &str, bundle: &str, key: &str) -> BTreeMap<String, String> {
    [
        ("list", "list".to_owned()),
        ("lookup", format!("lookup {bundle}/{key}")),
        ("store", "store".to_owned()),
        ("delete", "delete".to_owned()),
    ]
    .into_iter()
    .map(|(name, command)| (name.to_owned(), format!("{program} podman {command}")))
    .collect()
}

fn register(name: &str, options: &BTreeMap<String, String>, replace: bool) -> Result<()> {
    let mut arguments = vec!["secret".to_owned(), "create".to_owned()];
    // Only said when a registration of ours is there. Then this can never replace
    // someone else's, even one that was only just created.
    if replace {
        arguments.push("--replace".to_owned());
    }
    arguments.extend(["--driver".to_owned(), "shell".to_owned()]);
    for (option, command) in options {
        arguments.extend(["--driver-opts".to_owned(), format!("{option}={command}")]);
    }
    arguments.extend(["--label".to_owned(), format!("{LABEL}=true")]);
    arguments.extend([name.to_owned(), "-".to_owned()]);
    podman(arguments, "managed-by-kamukkam").map(drop)
}

/// The path of this command, for Podman and systemd to run.
fn program() -> Result<String> {
    let path = env::current_exe().context("cannot find the path of this command")?;
    match path.to_str() {
        // It goes into a shell command, a Podman option and a systemd unit, which
        // all have their own rules for quoting.
        Some(text)
            if text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._+-@".contains(&b)) =>
        {
            Ok(text.to_owned())
        }
        _ => bail!(
            "kmk is at {}, and Podman needs a path without spaces or special characters; /usr/local/bin/kmk is a good place",
            path.display()
        ),
    }
}

async fn sync() -> Result<ExitCode> {
    let program = program()?;
    let host = config::host().await?;
    // Two at once would trip over each other's registrations.
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(host.state.join("podman-sync.lock"))?;
    lock.lock()?;

    let wanted = wanted(&host).await?;
    let mut registered: BTreeMap<String, Registered> = registered()?
        .into_iter()
        .map(|secret| (secret.spec.name.clone(), secret))
        .collect();

    let mut healthy = wanted.unread.is_empty();
    let mut report = |name: &str, done: &str, result: Result<()>| match result {
        Ok(()) => println!("{done} {name}"),
        Err(error) => {
            healthy = false;
            eprintln!("error: {name}: {}", message::describe(&error));
        }
    };
    let mut current = 0;
    for (bundle, key) in &wanted.keys {
        let name = format!("{bundle}.{key}");
        let options = driver_options(&program, bundle.as_str(), key.as_str());
        match registered.remove(&name) {
            None => report(&name, "added", register(&name, &options, false)),
            Some(existing) if !existing.is_ours() => {
                let error = anyhow::anyhow!(
                    "Podman already has a secret with this name, which kamukkam did not create; remove it with `podman secret rm {name}` to use this one"
                );
                report(&name, "", Err(error));
            }
            Some(existing) if existing.has(&options) => current += 1,
            Some(_) => report(&name, "updated", register(&name, &options, true)),
        }
    }

    // What is left has no key any more, unless it could not be read just now.
    if !wanted.offline {
        for (name, existing) in registered {
            let bundle = name.split_once('.').map(|(bundle, _)| bundle);
            if !existing.is_ours() || wanted.unread.iter().any(|b| Some(b.as_str()) == bundle) {
                continue;
            }
            report(&name, "removed", unregister(&program, &existing));
        }
    }
    if current > 0 {
        println!("{current} already up to date");
    } else if wanted.keys.is_empty() && wanted.unread.is_empty() {
        println!("There are no secrets in this identity's scope yet.");
    }
    Ok(if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn unregister(program: &str, existing: &Registered) -> Result<()> {
    let options = driver_options(program, "removed", "removed");
    let delete = |options: &BTreeMap<String, String>| options.get("delete").cloned();
    if existing.spec.driver.options.as_ref().and_then(delete) != delete(&options) {
        // Podman runs the registered command first, and gives up if it fails. An
        // older one may name a path where kmk no longer is.
        register(&existing.spec.name, &options, true)?;
        return podman(["secret", "rm", &existing.spec.name], "").map(drop);
    }
    podman(["secret", "rm", &existing.id], "").map(drop)
}

/// The first line of each unit file. Files without it are not replaced.
const HEADER: &str =
    "# Written by `kmk podman install`. To change it, use `systemctl --user edit`.";
const TIMER: &str = "kamukkam-sync.timer";

fn units(program: &str) -> [(&'static str, String); 2] {
    [
        (
            "kamukkam-sync.service",
            format!(
                "{HEADER}
[Unit]
Description=Synchronise kamukkam secrets with Podman

[Service]
Type=oneshot
ExecStart={program} podman sync
TimeoutStartSec=2min
"
            ),
        ),
        (
            TIMER,
            format!(
                "{HEADER}
[Unit]
Description=Synchronise kamukkam secrets with Podman periodically

[Timer]
OnBootSec=1min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
"
            ),
        ),
    ]
}

async fn install() -> Result<ExitCode> {
    let program = program()?;
    // First, so that a problem shows here and not only in a log.
    if sync().await? != ExitCode::SUCCESS {
        return Ok(ExitCode::FAILURE);
    }
    let directory = config::user_units()?;
    let units = units(&program);
    for (name, _) in &units {
        let path = directory.join(name);
        match fs::read_to_string(&path) {
            Ok(text) if !text.starts_with(HEADER) => bail!(
                "{} was not written by this command, so it is left alone; remove it to continue",
                path.display()
            ),
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(error).with_context(|| path.display().to_string());
            }
            _ => {}
        }
    }
    fs::create_dir_all(&directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    for (name, text) in &units {
        let path = directory.join(name);
        fs::write(&path, text).with_context(|| format!("cannot write {}", path.display()))?;
        println!("wrote {}", path.display());
    }
    system("systemctl", &["--user", "daemon-reload"])?;
    system("systemctl", &["--user", "enable", "--now", TIMER])?;
    println!("Podman's secrets will be kept up to date from now on.");
    if system("loginctl", &["enable-linger"]).is_err() {
        eprintln!("warning: this user's services only run while they are signed in");
        eprintln!("warning: to start them at boot, run `sudo loginctl enable-linger $USER`");
    }
    Ok(ExitCode::SUCCESS)
}

fn system(program: &str, arguments: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run {program}"))?;
    if !output.status.success() {
        bail!(
            "{program} {}: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}
