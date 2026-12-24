use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use kamukkam_core::{
    Error, FileWitness, IdentityKey, Label, StoreUrl, Vault, secrecy::ExposeSecret,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::project::{FILE_NAME, Project};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    store: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    pub label: Label,
    pub identity_file: String,
    /// Only ever written by hand.
    #[serde(default, skip_serializing)]
    pub podman: PodmanSettings,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PodmanSettings {
    /// How long a lookup may wait for the store.
    #[serde(deserialize_with = "duration")]
    pub lookup_timeout: Duration,
    /// How long to leave the store alone after failing to reach it.
    #[serde(deserialize_with = "duration")]
    pub failure_backoff: Duration,
}

impl Default for PodmanSettings {
    fn default() -> Self {
        Self {
            lookup_timeout: Duration::from_secs(5),
            failure_backoff: Duration::from_secs(30),
        }
    }
}

fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_duration(&text)
        .ok_or_else(|| de::Error::custom(format!("expected a time such as \"5s\", got {text:?}")))
}

fn parse_duration(text: &str) -> Option<Duration> {
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let number: u64 = number.parse().ok()?;
    match unit {
        "ms" => Some(Duration::from_millis(number)),
        "s" => Some(Duration::from_secs(number)),
        "m" => Some(Duration::from_secs(number.checked_mul(60)?)),
        _ => None,
    }
}

impl Config {
    pub fn store(&self) -> kamukkam_core::Result<StoreUrl> {
        StoreUrl::from_parts(
            &self.store,
            self.endpoint.as_deref(),
            self.region.as_deref(),
        )
    }
}

/// Where this command keeps its files, after environment overrides.
pub struct Locations {
    pub config: PathBuf,
    identity_override: Option<PathBuf>,
    pub state: PathBuf,
    cache: PathBuf,
}

pub fn non_empty(name: &str) -> Option<PathBuf> {
    env::var_os(name).filter(|v| !v.is_empty()).map(Into::into)
}

fn home() -> Result<PathBuf> {
    non_empty("HOME").context("HOME is not set")
}

fn expand_home(path: &str) -> Result<PathBuf> {
    match path.strip_prefix("~/") {
        Some(rest) => Ok(home()?.join(rest)),
        None => Ok(PathBuf::from(path)),
    }
}

impl Locations {
    pub fn find() -> Result<Self> {
        let base = |name, fallback: &str| -> Result<PathBuf> {
            // The XDG rules say to ignore relative paths.
            match non_empty(name).filter(|path| path.is_absolute()) {
                Some(path) => Ok(path),
                None => Ok(home()?.join(fallback)),
            }
        };
        Ok(Self {
            config: match non_empty("KAMUKKAM_CONFIG") {
                Some(path) => path,
                None => base("XDG_CONFIG_HOME", ".config")?.join("kamukkam/config.toml"),
            },
            identity_override: non_empty("KAMUKKAM_IDENTITY_FILE"),
            state: base("XDG_STATE_HOME", ".local/state")?.join("kamukkam"),
            cache: base("XDG_CACHE_HOME", ".cache")?.join("kamukkam"),
        })
    }

    pub fn load(&self) -> Result<Option<Config>> {
        let text = match fs::read_to_string(&self.config) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| self.config.display().to_string()),
        };
        toml::from_str(&text)
            .map(Some)
            .with_context(|| self.config.display().to_string())
    }

    /// Where `init` puts a new key: beside the configuration.
    pub fn new_identity_file(&self) -> PathBuf {
        self.identity_override
            .clone()
            .unwrap_or_else(|| self.config.with_file_name("identity.key"))
    }

    /// The record of trusted revisions. Each store has its own.
    fn witness(&self, store: &StoreUrl) -> Result<FileWitness> {
        let directory = self.state.join("stores").join(directory_name(store));
        create_private_directory(&directory)?;
        // For people. Nothing reads it.
        let _ = fs::write(directory.join("url"), format!("{}\n", store.as_str()));
        Ok(FileWitness::new(directory.join("seen.json")))
    }

    pub fn identity_file(&self, config: &Config) -> Result<PathBuf> {
        match &self.identity_override {
            Some(path) => Ok(path.clone()),
            None => expand_home(&config.identity_file),
        }
    }

    fn cache(&self, store: &StoreUrl) -> PathBuf {
        self.cache.join(directory_name(store))
    }

    pub async fn vault(&self, store: &StoreUrl, key: IdentityKey) -> Result<Vault> {
        let (objects, prefix) = store.open().await?;
        let witness = Arc::new(self.witness(store)?);
        Ok(Vault::new(objects, prefix, key, witness).with_cache(self.cache(store)))
    }
}

fn directory_name(store: &StoreUrl) -> String {
    Sha256::digest(store.id())[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What every command except `init` needs.
pub struct Session {
    pub store: StoreUrl,
    pub source: StoreSource,
    pub vault: Vault,
}

/// What chose the store.
pub enum StoreSource {
    Environment,
    Project(Box<Project>),
    Settings,
}

/// Opens the store. On a machine that does not trust it yet, uses the trust code
/// from the project, if there is one.
pub async fn session() -> Result<Session> {
    let session = session_without_trust().await?;
    if let StoreSource::Project(project) = &session.source
        && let Some(code) = &project.trust
        && matches!(session.vault.anchor(), Err(Error::NotTrusted))
    {
        match session.vault.trust(code).await {
            Ok(_) => eprintln!(
                "This machine now trusts {}, using the code in {FILE_NAME}",
                session.store
            ),
            // The code is from before this identity was added.
            Err(Error::NotARecipient { .. }) => bail!(
                "this identity does not have access yet, or this {FILE_NAME} is from before it was added; once a teammate has run `kmk identity add` and pushed the file, pull it and try again"
            ),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(session)
}

/// Opens the store without contacting it.
pub async fn session_without_trust() -> Result<Session> {
    let locations = Locations::find()?;
    let config = locations.load()?;
    let missing = || no_identity(&locations);
    let (store, source) = if let Some(store) = non_empty("KAMUKKAM_STORE") {
        let store = store.to_str().context("KAMUKKAM_STORE is not valid text")?;
        (store.parse()?, StoreSource::Environment)
    } else if let Some(project) = Project::find()? {
        (
            project.store.clone(),
            StoreSource::Project(Box::new(project)),
        )
    } else {
        let store = config.as_ref().with_context(missing)?.store()?;
        (store, StoreSource::Settings)
    };
    // With both overrides, no configuration is needed. That is how a recovery
    // key is used on a new machine.
    let path = match (&locations.identity_override, &config) {
        (Some(path), None) => path.clone(),
        (_, config) => locations.identity_file(config.as_ref().with_context(missing)?)?,
    };
    Ok(Session {
        vault: locations.vault(&store, existing_identity(&path)?).await?,
        store,
        source,
    })
}

fn no_identity(locations: &Locations) -> String {
    format!(
        "this machine has no identity yet ({} does not exist); to join a team, run `kmk identity keygen --label <name>`, or to create a store, `kmk init`",
        locations.config.display()
    )
}

/// What the Podman commands need.
pub struct Host {
    pub vault: Vault,
    pub settings: PodmanSettings,
    pub state: PathBuf,
    /// The encrypted copies from this store.
    pub cache: PathBuf,
}

/// Opens this machine's own store, without contacting it.
///
/// Podman runs lookups in any directory, and with any environment. Nearby projects
/// and overrides must not change which store they use, so neither counts here.
pub async fn host() -> Result<Host> {
    let locations = Locations::find()?;
    let config = locations.load()?.with_context(|| no_identity(&locations))?;
    let store = config.store()?;
    let key = existing_identity(&expand_home(&config.identity_file)?)?;
    Ok(Host {
        vault: locations.vault(&store, key).await?,
        settings: config.podman,
        cache: locations.cache(&store),
        state: locations.state,
    })
}

fn existing_identity(path: &Path) -> Result<IdentityKey> {
    read_identity(path)?
        .with_context(|| format!("the identity file {} does not exist", path.display()))
}

/// Where systemd looks for a user's own units.
pub fn user_units() -> Result<PathBuf> {
    let config = match non_empty("XDG_CONFIG_HOME").filter(|path| path.is_absolute()) {
        Some(path) => path,
        None => home()?.join(".config"),
    };
    Ok(config.join("systemd/user"))
}

pub fn create_private_directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

/// Reads a private key, refusing a file that other users can access.
pub fn read_identity(path: &Path) -> Result<Option<IdentityKey>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mode = file.metadata()?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "other users can access the identity file {0} (mode {mode:o}); run `chmod 600 {0}`",
            path.display()
        );
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    // Files made by age-keygen also have comment lines.
    let mut keys = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    match (keys.next(), keys.next()) {
        (Some(key), None) => key
            .parse()
            .map(Some)
            .with_context(|| format!("{} is not an identity file", path.display())),
        _ => bail!("{} must contain exactly one key", path.display()),
    }
}

/// Saves a new private key. Never replaces an existing file.
pub fn write_identity(path: &Path, key: &IdentityKey) -> Result<()> {
    if let Some(directory) = path.parent() {
        create_private_directory(directory)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    writeln!(file, "{}", key.to_secret_string().expose_secret())?;
    file.sync_all()?;
    Ok(())
}

/// Writes the public identity beside its private key.
pub fn write_public(key_path: &Path, key: &IdentityKey) -> Result<PathBuf> {
    let mut path = key_path.as_os_str().to_owned();
    path.push(".pub");
    let path = PathBuf::from(path);
    fs::write(&path, format!("{}\n", key.public()))
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

/// Settings for a key file at `path`.
pub fn settings(store: &StoreUrl, label: &Label, path: &Path) -> Result<Config> {
    Ok(Config {
        store: store.url().to_owned(),
        endpoint: store.endpoint().map(str::to_owned),
        region: store.region().map(str::to_owned),
        label: label.clone(),
        identity_file: std::path::absolute(path)?
            .to_str()
            .context("the identity file path is not valid text")?
            .to_owned(),
        podman: PodmanSettings::default(),
    })
}

pub fn write_config(path: &Path, config: &Config) -> Result<()> {
    if let Some(directory) = path.parent() {
        create_private_directory(directory)?;
    }
    fs::write(path, toml::to_string(config)?)
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("5s"), Some(Duration::from_secs(5)));
        assert_eq!(parse_duration("2m"), Some(Duration::from_secs(120)));
        for bad in [
            "",
            "5",
            "s",
            "-5s",
            "5 s",
            "1.5s",
            "5h",
            "99999999999999999999s",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad:?}");
        }
    }
}
