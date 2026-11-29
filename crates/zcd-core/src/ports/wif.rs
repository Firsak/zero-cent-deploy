//! Workload Identity Federation: the GitHub Actions identity of an app's CI. zcd uses direct
//! WIF: roles go to a `principalSet` of the pool, never to a service account the workflow
//! impersonates. Grants themselves go through the resource ports (Cloud Run service,
//! runtime service account, AR repository, project, `zcd-dist` bucket); this port owns only
//! the pool and its OIDC provider.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;

use super::{PortError, Principal, ProjectId, ProjectNumber};

/// Issuer of GitHub Actions OIDC tokens.
pub const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Checks a pool or provider ID: 4–32 characters of `[a-z0-9-]`; the `gcp-` prefix is reserved
/// by Google. Shared by the adapter and the fake so both refuse the same IDs.
pub fn check_wif_id(kind: &str, id: &str) -> Result<(), PortError> {
    let valid = (4..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with("gcp-");
    if valid {
        Ok(())
    } else {
        Err(PortError::InvalidArgument {
            message: format!(
                "`{id}` is not a valid {kind} ID (4-32 characters of a-z, 0-9 and -, not \
                 starting with gcp-)"
            ),
        })
    }
}

/// `projects/{project}/locations/global/workloadIdentityPools/{pool_id}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadIdentityPoolName {
    pub project: ProjectId,
    pub pool_id: String,
}

impl WorkloadIdentityPoolName {
    /// The IAM member for every identity of the pool whose mapped `attribute` equals `value`,
    /// e.g. `attribute.repo_target` / `owner/repo:prod`. IAM names pools by
    /// project **number** in principal identifiers.
    pub fn principal_set(&self, number: ProjectNumber, attribute: &str, value: &str) -> Principal {
        Principal(format!(
            "principalSet://iam.googleapis.com/projects/{}/locations/global/\
             workloadIdentityPools/{}/attribute.{attribute}/{value}",
            number.0, self.pool_id
        ))
    }
}

impl fmt::Display for WorkloadIdentityPoolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "projects/{}/locations/global/workloadIdentityPools/{}",
            self.project, self.pool_id
        )
    }
}

/// `{pool}/providers/{provider_id}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadIdentityProviderName {
    pub pool: WorkloadIdentityPoolName,
    pub provider_id: String,
}

impl fmt::Display for WorkloadIdentityProviderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/providers/{}", self.pool, self.provider_id)
    }
}

/// Lifecycle state of a pool or provider. A deleted one keeps its ID for 30 days: it cannot be
/// created again, only undeleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifState {
    Active,
    Deleted,
    /// A state this enum does not know, kept verbatim.
    Other(String),
}

impl WifState {
    /// Maps the API's `state` string.
    pub fn from_api(value: &str) -> Self {
        match value {
            "ACTIVE" => Self::Active,
            "DELETED" => Self::Deleted,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// What zcd wants a pool to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentityPoolSpec {
    pub display_name: String,
    pub description: String,
    /// A disabled pool refuses every token exchange (CI deploys fail).
    pub disabled: bool,
}

/// Observed pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentityPool {
    pub name: WorkloadIdentityPoolName,
    pub spec: WorkloadIdentityPoolSpec,
    pub state: WifState,
}

/// What zcd wants an OIDC provider to be (GitHub Actions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcProviderSpec {
    pub display_name: String,
    pub description: String,
    pub disabled: bool,
    /// [`GITHUB_OIDC_ISSUER`] for GitHub Actions.
    pub issuer_uri: String,
    /// Empty: Google's default audience (the provider's full resource name).
    pub allowed_audiences: Vec<String>,
    /// Google attribute → CEL over the token, e.g. `google.subject` → `assertion.sub`,
    /// `attribute.repository` → `assertion.repository`.
    pub attribute_mapping: BTreeMap<String, String>,
    /// CEL condition every token must meet; zcd always sets one with repository owner and
    /// repository. `None` only when read from a provider without one (`audit` reports
    /// it).
    pub attribute_condition: Option<String>,
}

/// Observed OIDC provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentityProvider {
    pub name: WorkloadIdentityProviderName,
    pub spec: OidcProviderSpec,
    pub state: WifState,
}

/// IAM API v1, `projects.locations.workloadIdentityPools[.providers]`. Mutations wait for their
/// long-running operation and return the resource as read afterwards.
#[async_trait]
pub trait WorkloadIdentityApi: Send + Sync {
    /// A pool (also a deleted one, see [`WifState::Deleted`]), `None` if missing.
    async fn get_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<Option<WorkloadIdentityPool>, PortError>;
    /// Creates a pool; [`PortError::AlreadyExists`] if the ID is taken (also by a deleted pool).
    async fn create_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError>;
    /// Brings display name, description and `disabled` back to `spec`.
    async fn update_pool(
        &self,
        name: &WorkloadIdentityPoolName,
        spec: &WorkloadIdentityPoolSpec,
    ) -> Result<WorkloadIdentityPool, PortError>;
    /// Restores a pool deleted less than 30 days ago.
    async fn undelete_pool(
        &self,
        name: &WorkloadIdentityPoolName,
    ) -> Result<WorkloadIdentityPool, PortError>;
    /// A provider (also a deleted one), `None` if missing. A provider that is not OIDC (AWS,
    /// SAML) is [`PortError::Unsupported`].
    async fn get_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<Option<WorkloadIdentityProvider>, PortError>;
    /// Every provider of the pool that is not deleted, all pages (`audit`); empty when the pool
    /// does not exist. Providers that are not OIDC (AWS, SAML) are left out.
    async fn list_providers(
        &self,
        pool: &WorkloadIdentityPoolName,
    ) -> Result<Vec<WorkloadIdentityProvider>, PortError>;
    /// Creates an OIDC provider; [`PortError::AlreadyExists`] if the ID is taken.
    async fn create_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError>;
    /// Brings every field of `spec` back (display name, description, disabled, issuer,
    /// audiences, attribute mapping and condition).
    async fn update_provider(
        &self,
        name: &WorkloadIdentityProviderName,
        spec: &OidcProviderSpec,
    ) -> Result<WorkloadIdentityProvider, PortError>;
    /// Restores a provider deleted less than 30 days ago.
    async fn undelete_provider(
        &self,
        name: &WorkloadIdentityProviderName,
    ) -> Result<WorkloadIdentityProvider, PortError>;
    /// Soft-deletes a provider (`zcd down`): it stays readable as [`WifState::Deleted`] and can
    /// be undeleted for 30 days, its ID stays reserved meanwhile, then it is gone for good.
    /// Credentials it already issued keep working until they expire. [`PortError::NotFound`]
    /// if missing.
    async fn delete_provider(&self, name: &WorkloadIdentityProviderName) -> Result<(), PortError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> WorkloadIdentityPoolName {
        WorkloadIdentityPoolName {
            project: ProjectId::parse("zcd-home-4f2a1c").expect("project"),
            pool_id: "zcd-github".into(),
        }
    }

    #[test]
    fn names_and_principal_sets() {
        let provider = WorkloadIdentityProviderName {
            pool: pool(),
            provider_id: "github".into(),
        };
        assert_eq!(
            provider.to_string(),
            "projects/zcd-home-4f2a1c/locations/global/workloadIdentityPools/zcd-github/\
             providers/github"
        );
        assert_eq!(
            pool()
                .principal_set(
                    ProjectNumber(100000000042),
                    "repo_target",
                    "Firsak/blog:prod"
                )
                .0,
            "principalSet://iam.googleapis.com/projects/100000000042/locations/global/\
             workloadIdentityPools/zcd-github/attribute.repo_target/Firsak/blog:prod"
        );
    }

    #[test]
    fn ids_are_checked() {
        for ok in ["zcd-github", "gith", &"a".repeat(32)] {
            assert_eq!(check_wif_id("pool", ok), Ok(()), "{ok}");
        }
        for bad in [
            "abc",
            &"a".repeat(33),
            "gcp-zcd",
            "Zcd-gh",
            "zcd/gh",
            "zcd_gh",
        ] {
            assert!(check_wif_id("pool", bad).is_err(), "{bad}");
        }
        assert_eq!(WifState::from_api("DELETED"), WifState::Deleted);
        assert_eq!(
            WifState::from_api("STATE_UNSPECIFIED"),
            WifState::Other("STATE_UNSPECIFIED".into())
        );
    }
}
