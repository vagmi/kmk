use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use kamukkam_core::{Anchor, BundleName, StoreUrl};
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "kamukkam.toml";

/// A `kamukkam.toml`, which says where a project keeps its secrets. It holds no
/// secrets itself, and is meant to be committed.
pub struct Project {
    pub path: PathBuf,
    pub store: StoreUrl,
    pub bundle: BundleName,
    /// Lets a new machine trust the store without being given a code.
    pub trust: Option<Anchor>,
    /// The file exactly as it is.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust: Option<String>,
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
            trust: contents
                .trust
                .map(|code| code.parse())
                .transpose()
                .with_context(invalid)?,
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
                trust: None,
            })?,
            store: store.clone(),
            bundle: bundle.clone(),
            trust: None,
        })
    }

    /// Saves a newer trust code, creating the file if necessary. Keeps comments
    /// and everything else as they are. Returns whether anything changed.
    pub fn record_trust(&mut self, code: &Anchor) -> Result<bool> {
        // Someone may have changed the file since it was read.
        if let Some(current) = Self::read(&self.path)? {
            *self = current;
        }
        if let Some(current) = &self.trust
            && current.revision() >= code.revision()
        {
            return Ok(false);
        }
        self.replace_trust(code)?;
        Ok(true)
    }

    /// Saves the trust code of a store that was just created, whatever was there.
    pub fn replace_trust(&mut self, code: &Anchor) -> Result<()> {
        let mut document: toml_edit::DocumentMut = self.text.parse()?;
        document["trust"] = toml_edit::value(code.to_string());
        self.text = document.to_string();
        self.trust = Some(code.clone());
        fs::write(&self.path, &self.text)
            .with_context(|| format!("cannot write {}", self.path.display()))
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
