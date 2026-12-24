use std::{fmt, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use object_store::{
    ObjectStore, RetryConfig, gcp::GoogleCloudStorageBuilder, local::LocalFileSystem, path::Path,
};
use url::Url;

use crate::{Error, Result};

/// Where a store is: `gs://bucket/prefix` or `file:///directory`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreUrl {
    /// One spelling for each location, so it can identify local state.
    text: String,
    location: Location,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Location {
    Gcs { bucket: String, prefix: Path },
    Directory(PathBuf),
}

impl StoreUrl {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The directory of a `file://` store. It must exist before opening.
    pub fn directory(&self) -> Option<&std::path::Path> {
        match &self.location {
            Location::Directory(path) => Some(path),
            Location::Gcs { .. } => None,
        }
    }

    /// Connects, and returns the store with the prefix to use in it.
    ///
    /// On GCS this finds credentials in the usual places: `GOOGLE_*` variables,
    /// Application Default Credentials, then the VM's service account.
    pub fn open(&self) -> Result<(Arc<dyn ObjectStore>, Path)> {
        match &self.location {
            Location::Gcs { bucket, prefix } => {
                let store = GoogleCloudStorageBuilder::from_env()
                    .with_bucket_name(bucket)
                    .with_retry(RetryConfig {
                        max_retries: 5,
                        retry_timeout: Duration::from_secs(30),
                        ..RetryConfig::default()
                    })
                    .build()?;
                Ok((Arc::new(store), prefix.clone()))
            }
            Location::Directory(path) => {
                let store = LocalFileSystem::new_with_prefix(path)?.with_fsync(true);
                Ok((Arc::new(store), Path::default()))
            }
        }
    }
}

impl FromStr for StoreUrl {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let invalid = |reason| Error::InvalidStoreUrl {
            url: value.to_owned(),
            reason,
        };
        let url = Url::parse(value).map_err(|_| invalid("expected gs://bucket/prefix"))?;
        if url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
        {
            return Err(invalid("only a location is allowed"));
        }
        match url.scheme() {
            "gs" => {
                let bucket = url
                    .host_str()
                    .filter(|host| !host.is_empty())
                    .ok_or_else(|| invalid("it has no bucket"))?
                    .to_owned();
                let prefix = Path::from_url_path(url.path().trim_matches('/'))
                    .map_err(|_| invalid("invalid prefix"))?;
                let text = if prefix.is_root() {
                    format!("gs://{bucket}")
                } else {
                    format!("gs://{bucket}/{prefix}")
                };
                Ok(Self {
                    text,
                    location: Location::Gcs { bucket, prefix },
                })
            }
            "file" => {
                let path = url
                    .to_file_path()
                    .map_err(|()| invalid("expected file:///directory"))?;
                let path: PathBuf = path.components().collect();
                Ok(Self {
                    text: format!("file://{}", path.display()),
                    location: Location::Directory(path),
                })
            }
            "s3" => Err(invalid("S3 is not supported yet")),
            _ => Err(invalid("expected gs:// or file://")),
        }
    }
}

impl fmt::Display for StoreUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_have_one_spelling() {
        for (given, expected) in [
            ("gs://bucket/a/b", "gs://bucket/a/b"),
            ("gs://bucket/a/b/", "gs://bucket/a/b"),
            ("gs://bucket", "gs://bucket"),
            ("gs://bucket/", "gs://bucket"),
            ("file:///srv/store/", "file:///srv/store"),
        ] {
            let url: StoreUrl = given.parse().unwrap();
            assert_eq!(url.as_str(), expected);
            assert_eq!(url.as_str().parse::<StoreUrl>().unwrap(), url);
        }
    }

    #[test]
    fn other_urls_are_rejected() {
        for bad in [
            "",
            "bucket/prefix",
            "gs://",
            "gs://bucket//a//b",
            "gs://user:pw@bucket/a",
            "gs://bucket/a?x=1",
            "s3://bucket/a",
            "https://example.com",
            "file://relative/path",
        ] {
            assert!(bad.parse::<StoreUrl>().is_err(), "{bad:?}");
        }
    }
}
