//! AWS credentials for `object_store`, which does not read profiles itself.

use std::{error::Error as StdError, fs, sync::Arc};

use async_trait::async_trait;
use aws_config::{BehaviorVersion, Region, meta::ProviderChainError};
use aws_credential_types::provider::{
    ProvideCredentials, SharedCredentialsProvider, error::CredentialsError as SdkError,
};
use aws_smithy_runtime_api::client::result::ConnectorError;
use object_store::{CredentialProvider, aws::AwsCredential};

/// Why there are no credentials to use. The library's own errors take many lines.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialsError {
    #[error("could not reach the service that provides AWS credentials: {0}")]
    Unreachable(String),
    #[error("no AWS credentials found; sign in to AWS, or set AWS_PROFILE")]
    Missing,
    #[error("AWS credentials: {0}")]
    Failed(String),
}

impl CredentialsError {
    fn new(error: &SdkError, on_ec2: bool) -> Self {
        if let Some(chain) = error
            .source()
            .and_then(|source| source.downcast_ref::<ProviderChainError<SdkError>>())
        {
            // The chain ends with the metadata service that only EC2 instances
            // have. Not reaching it says nothing on any other machine.
            let offline = chain
                .attempts()
                .iter()
                .find(|attempt| is_network_failure(attempt.error()));
            return match offline {
                Some(attempt) if on_ec2 => Self::Unreachable(explain(attempt.error())),
                _ => Self::Missing,
            };
        }
        // From a provider that was set up, such as a role to assume.
        if is_network_failure(error) {
            Self::Unreachable(explain(error))
        } else {
            Self::Failed(explain(error))
        }
    }
}

fn causes<'a>(error: &'a SdkError) -> impl Iterator<Item = &'a (dyn StdError + 'static)> {
    let first: &'a (dyn StdError + 'static) = error;
    std::iter::successors(Some(first), |error| (*error).source())
}

fn is_network_failure(error: &SdkError) -> bool {
    matches!(error, SdkError::ProviderTimedOut(_))
        || causes(error)
            .filter_map(|cause| cause.downcast_ref::<ConnectorError>())
            .any(|error| error.is_io() || error.is_timeout())
}

/// The innermost cause, which says the most.
fn explain(error: &SdkError) -> String {
    causes(error).last().unwrap_or(error).to_string()
}

fn on_ec2() -> bool {
    // The first is for current instances, and the second for older ones on Xen.
    ["sys_vendor", "bios_version"].iter().any(|name| {
        fs::read_to_string(format!("/sys/class/dmi/id/{name}"))
            .is_ok_and(|text| text.to_ascii_lowercase().contains("amazon"))
    })
}

/// Lends the AWS credential chain to `object_store`. The chain does its own
/// caching and renewal.
#[derive(Debug)]
pub(crate) struct Credentials(Option<SharedCredentialsProvider>);

#[async_trait]
impl CredentialProvider for Credentials {
    type Credential = AwsCredential;

    async fn get_credential(&self) -> object_store::Result<Arc<AwsCredential>> {
        let failed = |error: CredentialsError| object_store::Error::Generic {
            store: "S3",
            source: error.into(),
        };
        let provider = self
            .0
            .as_ref()
            .ok_or_else(|| failed(CredentialsError::Missing))?;
        let found = provider
            .provide_credentials()
            .await
            .map_err(|error| failed(CredentialsError::new(&error, on_ec2())))?;
        Ok(Arc::new(AwsCredential {
            key_id: found.access_key_id().to_owned(),
            secret_key: found.secret_access_key().to_owned(),
            token: found.session_token().map(str::to_owned),
        }))
    }
}

/// The region and credentials to use. Looks for a region only if none is given,
/// because on EC2 that takes a request.
pub(crate) async fn settings(region: Option<&str>) -> (String, Credentials) {
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(region) = region {
        loader = loader.region(Region::new(region.to_owned()));
    }
    let config = loader.load().await;
    let region = config
        .region()
        .map_or_else(|| "us-east-1".to_owned(), ToString::to_string);
    (region, Credentials(config.credentials_provider()))
}

#[cfg(test)]
mod tests {
    use aws_config::meta::credentials::CredentialsProviderChain;
    use aws_credential_types::{Credentials as Keys, provider::future};

    use super::*;

    #[derive(Debug)]
    struct Failing(fn() -> SdkError);

    impl ProvideCredentials for Failing {
        fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
        where
            Self: 'a,
        {
            future::ProvideCredentials::ready(Err::<Keys, _>((self.0)()))
        }
    }

    fn unplugged() -> ConnectorError {
        ConnectorError::io(std::io::Error::other("Network unreachable").into())
    }

    async fn from_chain(last: fn() -> SdkError, on_ec2: bool) -> CredentialsError {
        let chain = CredentialsProviderChain::first_try(
            "Environment",
            Failing(|| SdkError::not_loaded("not set")),
        )
        .or_else("Ec2InstanceMetadata", Failing(last));
        CredentialsError::new(&chain.provide_credentials().await.unwrap_err(), on_ec2)
    }

    fn unreachable(error: CredentialsError) -> bool {
        crate::Error::Store(object_store::Error::Generic {
            store: "S3",
            source: error.into(),
        })
        .is_unreachable()
    }

    #[tokio::test]
    async fn only_ec2_expects_the_metadata_service() {
        let offline = || SdkError::not_loaded(unplugged());
        let error = from_chain(offline, true).await;
        assert!(
            error.to_string().ends_with(": Network unreachable"),
            "{error}"
        );
        assert!(unreachable(error));
        // A laptop that is not signed in to AWS.
        let error = from_chain(offline, false).await;
        assert!(matches!(error, CredentialsError::Missing), "{error}");
        assert!(!unreachable(error));
        // An instance without a role.
        let error = from_chain(|| SdkError::not_loaded("received 404"), true).await;
        assert!(!unreachable(error));
    }

    #[test]
    fn a_provider_can_be_unreachable_or_refuse() {
        for on_ec2 in [true, false] {
            let new = |error| CredentialsError::new(&error, on_ec2);
            assert!(unreachable(new(SdkError::provider_error(unplugged()))));
            assert!(!unreachable(new(SdkError::provider_error("access denied"))));
            let expired = std::io::Error::other("the session has expired");
            assert!(!unreachable(new(SdkError::provider_error(expired))));
        }
    }
}
