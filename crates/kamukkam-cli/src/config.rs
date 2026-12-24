use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use kamukkam_core::{FileWitness, IdentityKey, Label, StoreUrl, Vault, secrecy::ExposeSecret};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub store: String,
    pub label: Label,
    pub identity_file: String,
}

/// Where this command keeps its files, after environment overrides.
pub struct Locations {
    pub config: PathBuf,
    identity_override: Option<PathBuf>,
    state: PathBuf,
}

fn non_empty(name: &str) -> Option<PathBuf> {
    env::var_os(name).filter(|v| !v.is_empty()).map(Into::into)
}

fn home() -> Result<PathBuf> {
    non_empty("HOME").context("HOME is not set")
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

    pub fn identity_file(&self, config: &Config) -> Result<PathBuf> {
        if let Some(path) = &self.identity_override {
            return Ok(path.clone());
        }
        match config.identity_file.strip_prefix("~/") {
            Some(rest) => Ok(home()?.join(rest)),
            None => Ok(PathBuf::from(&config.identity_file)),
        }
    }

    /// The record of trusted revisions. Each store has its own.
    fn witness(&self, store: &StoreUrl) -> Result<FileWitness> {
        let name: String = Sha256::digest(store.as_str())[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let directory = self.state.join("stores").join(name);
        create_private_directory(&directory)?;
        // For people. Nothing reads it.
        let _ = fs::write(directory.join("url"), format!("{store}\n"));
        Ok(FileWitness::new(directory.join("seen.json")))
    }

    pub fn vault(&self, store: &StoreUrl, key: IdentityKey) -> Result<Vault> {
        let (objects, prefix) = store.open()?;
        let witness = Arc::new(self.witness(store)?);
        Ok(Vault::new(objects, prefix, key, witness))
    }
}

/// What every command except `init` needs.
pub struct Session {
    pub store: StoreUrl,
    pub vault: Vault,
}

pub fn session() -> Result<Session> {
    let locations = Locations::find()?;
    let config = locations.load()?.with_context(|| {
        format!(
            "{} does not exist; run `kamukkam init` first",
            locations.config.display()
        )
    })?;
    let store = env::var("KAMUKKAM_STORE")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| config.store.clone())
        .parse()?;
    let path = locations.identity_file(&config)?;
    let key = read_identity(&path)?
        .with_context(|| format!("the identity file {} does not exist", path.display()))?;
    Ok(Session {
        vault: locations.vault(&store, key)?,
        store,
    })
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

pub fn write_config(path: &Path, config: &Config) -> Result<()> {
    if let Some(directory) = path.parent() {
        create_private_directory(directory)?;
    }
    fs::write(path, toml::to_string(config)?)
        .with_context(|| format!("cannot write {}", path.display()))
}
