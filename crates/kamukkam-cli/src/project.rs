use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use kamukkam_core::{BundleName, StoreUrl};
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "kamukkam.toml";

/// A `kamukkam.toml`, which says where a project keeps its secrets. It holds no
/// secrets itself, and is meant to be committed.
pub struct Project {
    pub path: PathBuf,
    pub store: StoreUrl,
    pub bundle: BundleName,
    /// The file exactly as it is, so that approval can cover all of it.
    pub text: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    store: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    bundle: BundleName,
}

impl Project {
    /// Looks in the current directory, then in each one above it.
    pub fn find() -> Result<Option<Self>> {
        let start = env::current_dir().context("cannot find the current directory")?;
        for directory in start.ancestors() {
            if let Some(project) = Self::read(&directory.join(FILE_NAME))? {
                return Ok(Some(project));
            }
        }
        Ok(None)
    }

    fn read(path: &Path) -> Result<Option<Self>> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let invalid = || format!("{} is not valid", path.display());
        let contents: Contents = toml::from_str(&text).with_context(invalid)?;
        Ok(Some(Self {
            path: path.to_owned(),
            store: StoreUrl::from_parts(
                &contents.store,
                contents.endpoint.as_deref(),
                contents.region.as_deref(),
            )
            .with_context(invalid)?,
            bundle: contents.bundle,
            text,
        }))
    }

    /// Checks that a new file can go in the current directory. Does not write it.
    pub fn prepare(store: &StoreUrl, bundle: &BundleName) -> Result<Self> {
        let path = env::current_dir()?.join(FILE_NAME);
        if let Some(existing) = Self::read(&path)?
            && (existing.store != *store || existing.bundle != *bundle)
        {
            bail!(
                "{} already names a different store or bundle",
                path.display()
            );
        }
        Ok(Self {
            path,
            text: toml::to_string(&Contents {
                store: store.url().to_owned(),
                endpoint: store.endpoint().map(str::to_owned),
                region: store.region().map(str::to_owned),
                bundle: bundle.clone(),
            })?,
            store: store.clone(),
            bundle: bundle.clone(),
        })
    }

    /// Creates the file unless it is already there. Returns whether it did.
    pub fn write(&self) -> Result<bool> {
        if self.path.exists() {
            return Ok(false);
        }
        fs::write(&self.path, &self.text)
            .with_context(|| format!("cannot write {}", self.path.display()))?;
        Ok(true)
    }
}

pub fn bundle_or_default(given: Option<BundleName>) -> Result<BundleName> {
    match given {
        Some(bundle) => Ok(bundle),
        None => Ok(Project::find()?
            .with_context(|| format!("name a bundle, or run this in a project with a {FILE_NAME}"))?
            .bundle),
    }
}
