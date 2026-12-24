use std::{fmt, path::PathBuf, str::FromStr, sync::Arc, time::Duration};

use async_trait::async_trait;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use object_store::{
    CredentialProvider, ObjectStore, RetryConfig,
    aws::{AmazonS3Builder, AwsCredential},
    gcp::GoogleCloudStorageBuilder,
    local::LocalFileSystem,
    path::Path,
};
use url::Url;

use crate::{Error, Result};

/// Where a store is: `gs://bucket/prefix`, `s3://bucket/prefix` or
/// `file:///directory`.
///
/// S3 stores can also have a region, and an endpoint for other servers that speak
/// S3. Files keep these as separate settings. Where there is only room for one
/// value, they follow the URL: `s3://bucket/prefix?endpoint=http://host:port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreUrl {
    text: String,
    /// One spelling for each location, so it can identify local state.
    id: String,
    location: Location,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Location {
    Gcs {
        bucket: String,
        prefix: Path,
    },
    S3 {
        bucket: String,
        prefix: Path,
        endpoint: Option<String>,
        region: Option<String>,
    },
    Directory(PathBuf),
}

impl StoreUrl {
    /// Everything about the store in one value, which can be parsed again.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Combines settings that are kept separately.
    pub fn from_parts(url: &str, endpoint: Option<&str>, region: Option<&str>) -> Result<Self> {
        if endpoint.is_none() && region.is_none() {
            return url.parse();
        }
        let invalid = |reason| Error::InvalidStoreUrl {
            url: url.to_owned(),
            reason,
        };
        if !url.starts_with("s3://") || url.contains('?') {
            return Err(invalid(
                "an endpoint and a region can only go with a plain s3:// URL",
            ));
        }
        let mut options = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in [("endpoint", endpoint), ("region", region)] {
            if let Some(value) = value {
                options.append_pair(name, value);
            }
        }
        format!("{url}?{}", options.finish()).parse()
    }

    /// The URL without its options.
    pub fn url(&self) -> &str {
        self.text.split('?').next().unwrap_or_default()
    }

    pub fn endpoint(&self) -> Option<&str> {
        match &self.location {
            Location::S3 { endpoint, .. } => endpoint.as_deref(),
            _ => None,
        }
    }

    pub fn region(&self) -> Option<&str> {
        match &self.location {
            Location::S3 { region, .. } => region.as_deref(),
            _ => None,
        }
    }

    /// Names the location, without details that only affect how to reach it.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The directory of a `file://` store. It must exist before opening.
    pub fn directory(&self) -> Option<&std::path::Path> {
        match &self.location {
            Location::Directory(path) => Some(path),
            Location::Gcs { .. } | Location::S3 { .. } => None,
        }
    }

    /// Connects, and returns the store with the prefix to use in it.
    ///
    /// On GCS this finds credentials in the usual places: `GOOGLE_*` variables,
    /// Application Default Credentials, then the VM's service account. On S3 it
    /// uses the standard AWS chain, including profiles and SSO.
    pub async fn open(&self) -> Result<(Arc<dyn ObjectStore>, Path)> {
        match &self.location {
            Location::Gcs { bucket, prefix } => {
                let store = GoogleCloudStorageBuilder::from_env()
                    .with_bucket_name(bucket)
                    .with_retry(retry())
                    .build()?;
                Ok((Arc::new(store), prefix.clone()))
            }
            Location::S3 {
                bucket,
                prefix,
                endpoint,
                region,
            } => {
                let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
                let region = region
                    .clone()
                    .or_else(|| config.region().map(ToString::to_string))
                    .unwrap_or_else(|| "us-east-1".to_owned());
                let mut builder = AmazonS3Builder::new()
                    .with_bucket_name(bucket)
                    .with_region(region)
                    .with_retry(retry())
                    .with_credentials(Arc::new(AwsChain(config.credentials_provider())));
                if let Some(endpoint) = endpoint {
                    builder = builder
                        .with_endpoint(endpoint)
                        .with_allow_http(endpoint.starts_with("http://"));
                }
                Ok((Arc::new(builder.build()?), prefix.clone()))
            }
            Location::Directory(path) => {
                let store = LocalFileSystem::new_with_prefix(path)?.with_fsync(true);
                Ok((Arc::new(store), Path::default()))
            }
        }
    }
}

fn retry() -> RetryConfig {
    RetryConfig {
        max_retries: 5,
        retry_timeout: Duration::from_secs(30),
        ..RetryConfig::default()
    }
}

/// Lends the AWS credential chain to `object_store`, which does not read
/// profiles itself. The chain does its own caching and renewal.
#[derive(Debug)]
struct AwsChain(Option<SharedCredentialsProvider>);

#[async_trait]
impl CredentialProvider for AwsChain {
    type Credential = AwsCredential;

    async fn get_credential(&self) -> object_store::Result<Arc<AwsCredential>> {
        let failed =
            |source: Box<dyn std::error::Error + Send + Sync>| object_store::Error::Generic {
                store: "S3",
                source,
            };
        let provider = self
            .0
            .as_ref()
            .ok_or_else(|| failed("no AWS credentials are configured".into()))?;
        let found = provider
            .provide_credentials()
            .await
            .map_err(|error| failed(error.into()))?;
        Ok(Arc::new(AwsCredential {
            key_id: found.access_key_id().to_owned(),
            secret_key: found.secret_access_key().to_owned(),
            token: found.session_token().map(str::to_owned),
        }))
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
        if (url.query().is_some() && url.scheme() != "s3")
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
        {
            return Err(invalid("only a location is allowed"));
        }
        match url.scheme() {
            scheme @ ("gs" | "s3") => {
                let bucket = url
                    .host_str()
                    .filter(|host| !host.is_empty())
                    .ok_or_else(|| invalid("it has no bucket"))?
                    .to_owned();
                let prefix = Path::from_url_path(url.path().trim_matches('/'))
                    .map_err(|_| invalid("invalid prefix"))?;
                let mut id = format!("{scheme}://{bucket}");
                if !prefix.is_root() {
                    id = format!("{id}/{prefix}");
                }
                if scheme == "gs" {
                    return Ok(Self {
                        text: id.clone(),
                        id,
                        location: Location::Gcs { bucket, prefix },
                    });
                }
                let (mut endpoint, mut region) = (None, None);
                for (name, value) in url.query_pairs() {
                    let slot = match name.as_ref() {
                        "endpoint" => &mut endpoint,
                        "region" => &mut region,
                        _ => return Err(invalid("only endpoint and region can follow the ?")),
                    };
                    if value.is_empty() || slot.replace(value.into_owned()).is_some() {
                        return Err(invalid("endpoint and region need one value each"));
                    }
                }
                if let Some(given) = &mut endpoint {
                    *given = parse_endpoint(given)
                        .ok_or_else(|| invalid("the endpoint must look like http://host:port"))?;
                    id = format!("{id}?endpoint={given}");
                }
                let text = match &region {
                    Some(region) => {
                        if !region
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        {
                            return Err(invalid("invalid region"));
                        }
                        let separator = if endpoint.is_some() { '&' } else { '?' };
                        format!("{id}{separator}region={region}")
                    }
                    None => id.clone(),
                };
                Ok(Self {
                    text,
                    id,
                    location: Location::S3 {
                        bucket,
                        prefix,
                        endpoint,
                        region,
                    },
                })
            }
            "file" => {
                let path = url
                    .to_file_path()
                    .map_err(|()| invalid("expected file:///directory"))?;
                let path: PathBuf = path.components().collect();
                let text = format!("file://{}", path.display());
                Ok(Self {
                    id: text.clone(),
                    text,
                    location: Location::Directory(path),
                })
            }
            _ => Err(invalid("expected gs://, s3:// or file://")),
        }
    }
}

/// Accepts only a scheme, host and port, and returns them in one spelling.
fn parse_endpoint(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    let plain = matches!(url.scheme(), "http" | "https")
        // Others, such as &, would be read differently as part of a store URL.
        && url.host_str().is_some_and(|host| {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._:[]".contains(&b))
        })
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    plain.then(|| url.as_str().trim_end_matches('/').to_owned())
}

/// For people. Use [`StoreUrl::as_str`] to save it.
impl fmt::Display for StoreUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.url())?;
        if let Some(endpoint) = self.endpoint() {
            write!(f, " at {endpoint}")?;
        }
        Ok(())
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
            ("s3://bucket/a/", "s3://bucket/a"),
            (
                "s3://bucket/a?region=eu-west-1",
                "s3://bucket/a?region=eu-west-1",
            ),
            (
                "s3://bucket/a?region=x&endpoint=http%3A%2F%2FLocalhost%3A8333%2F",
                "s3://bucket/a?endpoint=http://localhost:8333&region=x",
            ),
        ] {
            let url: StoreUrl = given.parse().unwrap();
            assert_eq!(url.as_str(), expected);
            assert_eq!(url.as_str().parse::<StoreUrl>().unwrap(), url);
        }
    }

    #[test]
    fn separate_settings_make_the_same_store() {
        let parts = StoreUrl::from_parts("s3://b/a", Some("http://h:1/"), Some("x")).unwrap();
        assert_eq!(parts.as_str(), "s3://b/a?endpoint=http://h:1&region=x");
        assert_eq!(parts.url(), "s3://b/a");
        assert_eq!(parts.endpoint(), Some("http://h:1"));
        assert_eq!(parts.region(), Some("x"));
        assert_eq!(parts.to_string(), "s3://b/a at http://h:1");
        assert_eq!(
            StoreUrl::from_parts("gs://b", None, None).unwrap().url(),
            "gs://b"
        );
        for (url, endpoint) in [
            ("gs://b/a", "http://h"),
            ("s3://b/a?region=x", "http://h"),
            ("s3://b/a", "http://h&region=y"),
            ("s3://b/a", "h:1"),
        ] {
            assert!(
                StoreUrl::from_parts(url, Some(endpoint), None).is_err(),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn the_region_does_not_change_which_store_it_is() {
        let id = |url: &str| url.parse::<StoreUrl>().unwrap().id().to_owned();
        assert_eq!(id("s3://b/a?region=x"), id("s3://b/a"));
        assert_ne!(id("s3://b/a?endpoint=http://h"), id("s3://b/a"));
        assert_ne!(id("s3://b/a"), id("gs://b/a"));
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
            "s3://bucket/a?endpoint=",
            "s3://bucket/a?endpoint=localhost:8333",
            "s3://bucket/a?endpoint=http://u:p@host",
            "s3://bucket/a?endpoint=http://host/path",
            "s3://bucket/a?region=a&region=b",
            "s3://bucket/a?key=secret",
            "https://example.com",
            "file://relative/path",
        ] {
            assert!(bad.parse::<StoreUrl>().is_err(), "{bad:?}");
        }
    }
}
