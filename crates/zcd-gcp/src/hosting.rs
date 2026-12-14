//! [`HostingApi`] over the Firebase Hosting REST API (`v1beta1`).
//!
//! Behaviour verified against the live API:
//! * a version may be config-only (rewrites to Cloud Run, no files): create → `PATCH
//!   status=FINALIZED` → `POST releases?versionName=…`;
//! * re-releasing the version that is already live is rejected (400 FAILED_PRECONDITION), so a
//!   CDN purge publishes a **new** version with the same config ([`republish_current_version`]);
//! * `POST releases` with `{"type":"SITE_DISABLE"}` and no `versionName` disables the site
//!   ([`HostingApi::disable_site`]).
//! * every version, config-only ones included, holds two files Firebase adds itself
//!   (`/__/firebase/init.js`, `init.json`; seen live on 2026-11-11), so `fileCount` is 2 even for
//!   the versions zcd makes. [`HostingVersion::file_count`] is that raw count;
//!   [`HostingApi::site_file_count`] lists the files (`versions.files.list`) and counts only those
//!   outside `/__/`.
//! * `customDomains.create` answers an operation that is not done and carries only metadata
//!   (`CustomDomainMetadata` with `liveMigrationSteps`), no response; polling that operation
//!   answers 404. The custom domain itself can be read with GET about 5 s later, with the records
//!   Firebase asks for in `requiredDnsUpdates.desired[].records[]` (the address record) and
//!   `cert.verification.dns.desired[].records[]` (the `_acme-challenge` TXT), each with a
//!   `requiredAction` (seen live on 2026-11-28). So [`HostingApi::create_custom_domain`] waits
//!   for the domain resource, never for the operation. `validateOnly=true` answers the same kind
//!   of operation and never returns the records, so zcd does not use it.
//! * deleting a custom domain (in the Firebase console, for example) only marks it deleted: GET
//!   still returns it, with `deleteTime` and `expireTime` (the purge time) next to its old states
//!   and `requiredDnsUpdates`, and `customDomains.list` without `showDeleted` leaves it out. A
//!   `customDomains.create` of the same name replaced it: about 6 s later GET read a fresh domain
//!   with a new `createTime` and no `deleteTime` or `expireTime` (seen live on 2026-11-29). So
//!   [`HostingApi::create_custom_domain`] waits for a domain that is not deleted. zcd does not
//!   use `:undelete`: a domain restored that way stayed `HOST_UNHOSTED` for over 20 minutes
//!   with its records in place, while new domains became active about 7 minutes after theirs.
//! * a record Firebase asks for (`desired`, `requiredAction: "ADD"`) that DNS already has is
//!   also listed under `discovered` with the same value (seen live for the `_acme-challenge`
//!   TXT). [`CustomDomain::required_records`] leaves such records out and
//!   [`CustomDomain::present_records`] lists them, so "asked for and in place" stays apart from
//!   "not asked for yet".
//! * `updateTime` stayed at the create time while a domain became `HOST_ACTIVE` with an active
//!   certificate (seen live); [`CustomDomain::updated_at`] is that value as written.
//!
//! Live configs that use fields zcd does not model fail with [`PortError::Unsupported`] instead
//! of being silently dropped, so a route merge can never delete another app's rules.
//! Listings ([`HostingApi::list_versions`]) do not decode configs, so a foreign version never
//! breaks a prune.
//!
//! Assumed REST shapes (from the reference, not yet exercised live): `versions.list`
//! (`versions[]`, `nextPageToken`, `createTime`), `versions.delete` (empty answer),
//! `customDomains.list` (`customDomains[]`, `nextPageToken`), `requiredAction: "REMOVE"` on
//! records Firebase wants gone (only `ADD` was seen live), and a `message` in the body of a
//! version release ([`HostingApi::release_with_message`]; live, a `SITE_DISABLE` release kept
//! the `message` it was posted with, and `releases.list` returned it).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zcd_core::ports::{
    CustomDomain, DnsRecordKind, HeaderRule, HostingApi, HostingConfig, HostingVersion,
    HostingVersionInfo, PortError, ProjectId, Redirect, Release, ReleaseKind, RequiredDnsRecord,
    Rewrite, RewriteTarget, Site, SiteId, TrailingSlash, UrlPattern, VersionName, VersionStatus,
};

use crate::http::{GcpClient, api_url, path_segment};
use crate::lro::{self, Operation};
use crate::wire::{timestamp_from_wire, unsupported};

/// Page size of version, release and file listings (the API's maximum is 100).
const PAGE_SIZE: &str = "100";

/// Paths Firebase reserves and fills itself in every version (`/__/firebase/init.js`, ...).
const RESERVED_PATH_PREFIX: &str = "/__/";

/// Cloud Run region Firebase uses when a rewrite omits it.
const DEFAULT_RUN_REGION: &str = "us-central1";

/// Firebase Hosting REST adapter. Custom domains live under `projects/{project}/sites/…`, so the
/// adapter is bound to the host project that owns the sites; [`HostingRest::unbound`] serves the
/// calls that name their project themselves.
pub struct HostingRest {
    client: Arc<GcpClient>,
    /// `None` for [`HostingRest::unbound`].
    project: Option<ProjectId>,
}

impl HostingRest {
    /// Adapter for the sites of `project`.
    pub fn new(client: Arc<GcpClient>, project: ProjectId) -> Self {
        Self {
            client,
            project: Some(project),
        }
    }

    /// Adapter bound to no project, for reads across projects (`zcd ls`). Getting and creating
    /// one custom domain need the bound project and fail with [`PortError::InvalidArgument`];
    /// every other call works.
    pub fn unbound(client: Arc<GcpClient>) -> Self {
        Self {
            client,
            project: None,
        }
    }

    fn bound_project(&self) -> Result<&ProjectId, PortError> {
        self.project
            .as_ref()
            .ok_or_else(|| PortError::InvalidArgument {
                message: "this Hosting adapter is bound to no project; custom-domain calls of \
                          one domain need one"
                    .to_owned(),
            })
    }

    /// `projects/{project}/sites/{site}/customDomains`.
    fn domains_parent(project: &ProjectId, site: &SiteId) -> Result<String, PortError> {
        Ok(format!(
            "projects/{project}/sites/{}/customDomains",
            site_segment(site)?
        ))
    }

    fn url(&self, relative: &str) -> Result<Url, PortError> {
        api_url(
            &api_url(&self.client.endpoints().hosting, "v1beta1/")?,
            relative,
        )
    }

    fn custom_domain_path(&self, site: &SiteId, domain: &str) -> Result<String, PortError> {
        Ok(format!(
            "{}/{}",
            Self::domains_parent(self.bound_project()?, site)?,
            path_segment("domain", domain)?
        ))
    }

    /// `POST sites/{site}/releases?versionName=…` with `body` (`{}`, or the release message).
    async fn post_release(
        &self,
        site: &SiteId,
        version: &VersionName,
        body: Value,
    ) -> Result<Release, PortError> {
        let site = site_segment(site)?;
        version_path(version)?;
        if !version.0.starts_with(&format!("sites/{site}/versions/")) {
            return Err(PortError::InvalidArgument {
                message: format!("version {} does not belong to site {site}", version.0),
            });
        }
        let mut url = self.url(&format!("sites/{site}/releases"))?;
        url.query_pairs_mut().append_pair("versionName", &version.0);
        let raw: Value = self.client.post(url, &body).await?;
        parse_release(raw)
    }
}

#[async_trait]
impl HostingApi for HostingRest {
    async fn list_sites(&self, project: &ProjectId) -> Result<Vec<Site>, PortError> {
        let mut sites = Vec::new();
        self.client
            .get_all_pages(
                self.url(&format!("projects/{project}/sites"))?,
                |page: ListSitesPage| {
                    for wire in page.sites {
                        sites.push(site_from_wire(project, wire)?);
                    }
                    Ok(page.next_page_token)
                },
            )
            .await?;
        Ok(sites)
    }

    async fn create_site(&self, project: &ProjectId, site: &SiteId) -> Result<Site, PortError> {
        let mut url = self.url(&format!("projects/{project}/sites"))?;
        url.query_pairs_mut()
            .append_pair("siteId", site_segment(site)?);
        let wire: WireSite = self.client.post(url, &json!({})).await?;
        site_from_wire(project, wire)
    }

    async fn current_release(&self, site: &SiteId) -> Result<Option<Release>, PortError> {
        // The live channel only: the site-level release list also contains releases of preview
        // channels, which must never be taken as what visitors see. Newest first.
        let mut url = self.url(&format!(
            "sites/{}/channels/live/releases",
            site_segment(site)?
        ))?;
        url.query_pairs_mut().append_pair("pageSize", "1");
        let page: ListReleasesPage = self.client.get(url).await?;
        page.releases
            .into_iter()
            .next()
            .map(parse_release)
            .transpose()
    }

    async fn get_version(
        &self,
        version: &VersionName,
    ) -> Result<Option<HostingVersion>, PortError> {
        let raw: Option<Value> = self
            .client
            .get_optional(self.url(&version_path(version)?)?)
            .await?;
        raw.map(parse_version).transpose()
    }

    /// Firebase adds `/__/firebase/init.js` and `/__/firebase/init.json` to every version,
    /// config-only ones included (seen live on 2026-11-11), so `fileCount` alone would report
    /// files for every version. The listing must account for all `fileCount` files.
    async fn site_file_count(&self, version: &HostingVersion) -> Result<u64, PortError> {
        let total = version.file_count;
        if total == 0 {
            return Ok(0);
        }
        let mut url = self.url(&format!("{}/files", version_path(&version.name)?))?;
        url.query_pairs_mut().append_pair("pageSize", PAGE_SIZE);
        let (mut listed, mut site_files) = (0u64, 0u64);
        self.client
            .get_all_pages(url, |page: ListFilesPage| {
                for file in page.files {
                    listed += 1;
                    if !file.path.starts_with(RESERVED_PATH_PREFIX) {
                        site_files += 1;
                    }
                }
                Ok(page.next_page_token)
            })
            .await?;
        if listed != total {
            return Err(unsupported(format!(
                "version {} reports {total} file(s) but lists {listed}",
                version.name.0
            )));
        }
        Ok(site_files)
    }

    /// Two requests: create the version, then finalize it. When the finalize request fails
    /// (for example 403 billing disabled right after a billing link), the created version stays
    /// behind unfinalized and unreleased: it serves nothing, and a caller that repeats the
    /// method creates a new one (the old one is not cleaned up).
    async fn create_version(
        &self,
        site: &SiteId,
        config: &HostingConfig,
    ) -> Result<VersionName, PortError> {
        let url = self.url(&format!("sites/{}/versions", site_segment(site)?))?;
        let created: Value = self
            .client
            .post(url, &json!({ "config": config_to_wire(config)? }))
            .await?;
        let created = parse_version(created)?;
        // Config-only version: no populateFiles/upload step is needed.
        let mut url = self.url(&version_path(&created.name)?)?;
        url.query_pairs_mut().append_pair("updateMask", "status");
        let finalized: Value = self
            .client
            .patch(url, &json!({ "status": "FINALIZED" }))
            .await?;
        let finalized = parse_version(finalized)?;
        if finalized.status != VersionStatus::Finalized {
            return Err(PortError::Unsupported {
                message: format!(
                    "version {} is {:?} after finalizing",
                    finalized.name.0, finalized.status
                ),
            });
        }
        Ok(finalized.name)
    }

    /// Disables the site: `POST sites/{site}/releases` with `{"type":"SITE_DISABLE"}` and no
    /// version. Visitors get 404 within seconds. Normally only the kill switch does this;
    /// `zcd revive` does it when the kill switch trips again right after a site was re-enabled.
    async fn disable_site(&self, site: &SiteId) -> Result<Release, PortError> {
        let url = self.url(&format!("sites/{}/releases", site_segment(site)?))?;
        let raw: Value = self
            .client
            .post(url, &json!({ "type": "SITE_DISABLE" }))
            .await?;
        parse_release(raw)
    }

    async fn release(&self, site: &SiteId, version: &VersionName) -> Result<Release, PortError> {
        self.post_release(site, version, json!({})).await
    }

    async fn release_with_message(
        &self,
        site: &SiteId,
        version: &VersionName,
        message: &str,
    ) -> Result<Release, PortError> {
        self.post_release(site, version, json!({ "message": message }))
            .await
    }

    async fn create_custom_domain(
        &self,
        site: &SiteId,
        domain: &str,
    ) -> Result<CustomDomain, PortError> {
        let parent = Self::domains_parent(self.bound_project()?, site)?;
        let mut url = self.url(&parent)?;
        url.query_pairs_mut()
            .append_pair("customDomainId", path_segment("domain", domain)?);
        let operation: Operation = self.client.post(url, &json!({})).await?;
        match operation.outcome() {
            Some(Ok(response)) if !response.is_null() => {
                let created = parse_custom_domain(response)?;
                if !created.is_deleted() {
                    return Ok(created);
                }
            }
            Some(Err(err)) => return Err(err),
            _ => {}
        }
        // Live, the operation is not done and has only metadata, and polling it answers 404;
        // the domain resource can be read seconds later, so wait for that instead. Over a
        // deleted domain, GET may still answer the deleted one until the new one replaces it.
        let what = format!("custom domain {domain}");
        lro::poll_until(self.client.lro_policy(), &what, || async {
            Ok(self
                .get_custom_domain(site, domain)
                .await?
                .filter(|found| !found.is_deleted()))
        })
        .await
    }

    async fn get_custom_domain(
        &self,
        site: &SiteId,
        domain: &str,
    ) -> Result<Option<CustomDomain>, PortError> {
        let url = self.url(&self.custom_domain_path(site, domain)?)?;
        let raw: Option<Value> = self.client.get_optional(url).await?;
        raw.map(parse_custom_domain).transpose()
    }

    async fn list_versions(&self, site: &SiteId) -> Result<Vec<HostingVersionInfo>, PortError> {
        let mut url = self.url(&format!("sites/{}/versions", site_segment(site)?))?;
        url.query_pairs_mut().append_pair("pageSize", PAGE_SIZE);
        let mut versions = Vec::new();
        self.client
            .get_all_pages(url, |page: ListVersionsPage| {
                for wire in page.versions {
                    versions.push(version_info_from_wire(wire)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        versions.sort_by_key(|version: &HostingVersionInfo| std::cmp::Reverse(version.created_at));
        Ok(versions)
    }

    async fn list_releases(&self, site: &SiteId) -> Result<Vec<Release>, PortError> {
        // The live channel only, like `current_release`: preview-channel releases never count.
        let mut url = self.url(&format!(
            "sites/{}/channels/live/releases",
            site_segment(site)?
        ))?;
        url.query_pairs_mut().append_pair("pageSize", PAGE_SIZE);
        let mut releases = Vec::new();
        self.client
            .get_all_pages(url, |page: ListReleasesPage| {
                for raw in page.releases {
                    let time: WireReleaseTime =
                        serde_json::from_value(raw.clone()).map_err(|err| {
                            unsupported(format!("cannot decode a Hosting release: {err}"))
                        })?;
                    let released_at = time
                        .release_time
                        .as_deref()
                        .map(timestamp_from_wire)
                        .transpose()?;
                    releases.push((released_at, parse_release(raw)?));
                }
                Ok(page.next_page_token)
            })
            .await?;
        // Newest first; the API already answers in that order, the sort only makes it certain.
        releases.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        Ok(releases.into_iter().map(|(_, release)| release).collect())
    }

    async fn delete_version(&self, version: &VersionName) -> Result<(), PortError> {
        let url = self.url(&version_path(version)?)?;
        let _: Value = self.client.delete(url).await?;
        Ok(())
    }

    async fn list_custom_domains(
        &self,
        project: &ProjectId,
        site: &SiteId,
    ) -> Result<Vec<CustomDomain>, PortError> {
        let mut url = self.url(&Self::domains_parent(project, site)?)?;
        url.query_pairs_mut().append_pair("pageSize", PAGE_SIZE);
        let mut domains = Vec::new();
        self.client
            .get_all_pages(url, |page: ListCustomDomainsPage| {
                for raw in page.custom_domains {
                    domains.push(parse_custom_domain(raw)?);
                }
                Ok(page.next_page_token)
            })
            .await?;
        domains.sort_by(|a: &CustomDomain, b: &CustomDomain| a.domain.cmp(&b.domain));
        Ok(domains)
    }

    async fn delete_custom_domain(
        &self,
        project: &ProjectId,
        site: &SiteId,
        domain: &str,
    ) -> Result<(), PortError> {
        let path = format!(
            "{}/{}",
            Self::domains_parent(project, site)?,
            path_segment("domain", domain)?
        );
        // The answer is a long-running operation; the domain is marked deleted at once (a GET
        // returns it with `deleteTime`), so the caller reads the domain instead of the operation.
        match self.client.delete::<Value>(self.url(&path)?).await {
            Ok(_) | Err(PortError::NotFound { .. }) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// CDN purge for a site: publishes a **new** version with the live version's config and
/// releases it. Re-releasing the live version itself is rejected by the API. Refuses when the
/// site is disabled (`SITE_DISABLE`): republishing would silently re-open what the kill switch
/// closed; and when the live version serves site files (outside the reserved `/__/` paths): the
/// copy holds the config only. Works with any [`HostingApi`] (REST or fake).
pub async fn republish_current_version(
    hosting: &dyn HostingApi,
    site: &SiteId,
) -> Result<Release, PortError> {
    let current =
        hosting
            .current_release(site)
            .await?
            .ok_or_else(|| PortError::FailedPrecondition {
                message: format!("site {} has never been released", site.0),
            })?;
    if current.kind == ReleaseKind::SiteDisable {
        return Err(PortError::FailedPrecondition {
            message: format!(
                "site {} is disabled (SITE_DISABLE); release its prior version first",
                site.0
            ),
        });
    }
    let version_name = current.version.ok_or_else(|| PortError::Unsupported {
        message: format!("release {} names no version", current.name),
    })?;
    let version =
        hosting
            .get_version(&version_name)
            .await?
            .ok_or_else(|| PortError::FailedPrecondition {
                message: format!("live version {} no longer exists", version_name.0),
            })?;
    if version.file_count > 0 {
        let files = hosting.site_file_count(&version).await?;
        if files > 0 {
            // The new version carries the config only: its files would be gone.
            return Err(PortError::FailedPrecondition {
                message: format!(
                    "live version {} serves {files} file(s); a config-only copy would drop them",
                    version_name.0
                ),
            });
        }
    }
    let fresh = hosting.create_version(site, &version.config).await?;
    hosting.release(site, &fresh).await
}

fn site_segment(site: &SiteId) -> Result<&str, PortError> {
    path_segment("site id", &site.0)
}

/// Checks `sites/{site}/versions/{id}` and returns it as a relative path.
fn version_path(version: &VersionName) -> Result<String, PortError> {
    let parts: Vec<&str> = version.0.split('/').collect();
    match parts.as_slice() {
        ["sites", site, "versions", id] => Ok(format!(
            "sites/{}/versions/{}",
            path_segment("site id", site)?,
            path_segment("version id", id)?
        )),
        _ => Err(PortError::InvalidArgument {
            message: format!("`{}` is not a Hosting version name", version.0),
        }),
    }
}

// ---------------------------------------------------------------------------------------------
// Sites, releases, versions
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListSitesPage {
    #[serde(default)]
    sites: Vec<WireSite>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSite {
    name: String,
    #[serde(default)]
    default_url: Option<String>,
}

fn site_from_wire(project: &ProjectId, wire: WireSite) -> Result<Site, PortError> {
    let id = match wire.name.rsplit_once("/sites/") {
        Some((_, id)) if !id.is_empty() && !id.contains('/') => id.to_owned(),
        _ => {
            return Err(unsupported(format!(
                "`{}` is not a Hosting site name",
                wire.name
            )));
        }
    };
    let default_url = wire
        .default_url
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("https://{id}.web.app"));
    Ok(Site {
        id: SiteId(id),
        project: project.clone(),
        default_url,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListReleasesPage {
    #[serde(default)]
    releases: Vec<Value>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireReleaseTime {
    #[serde(default)]
    release_time: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListVersionsPage {
    #[serde(default)]
    versions: Vec<WireVersionInfo>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListFilesPage {
    #[serde(default)]
    files: Vec<WireFile>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct WireFile {
    path: String,
}

/// A listed version: name, state and creation time; the config is deliberately not decoded.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireVersionInfo {
    name: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    create_time: Option<String>,
}

fn version_info_from_wire(wire: WireVersionInfo) -> Result<HostingVersionInfo, PortError> {
    Ok(HostingVersionInfo {
        status: version_status(&wire.name, wire.status.as_deref())?,
        created_at: wire
            .create_time
            .as_deref()
            .map(timestamp_from_wire)
            .transpose()?,
        name: VersionName(wire.name),
    })
}

fn version_status(name: &str, status: Option<&str>) -> Result<VersionStatus, PortError> {
    match status {
        Some("CREATED") => Ok(VersionStatus::Created),
        Some("FINALIZED") => Ok(VersionStatus::Finalized),
        Some("DELETED") => Ok(VersionStatus::Deleted),
        Some("ABANDONED") => Ok(VersionStatus::Abandoned),
        Some("EXPIRED") => Ok(VersionStatus::Expired),
        Some("CLONING") => Ok(VersionStatus::Cloning),
        other => Err(unsupported(format!(
            "version {name} has unknown status {other:?}"
        ))),
    }
}

#[derive(Deserialize)]
struct WireRelease {
    name: String,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    version: Option<WireVersionRef>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct WireVersionRef {
    name: String,
}

fn parse_release(raw: Value) -> Result<Release, PortError> {
    let wire: WireRelease = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a Hosting release: {err}")))?;
    let kind = match wire.kind.as_deref() {
        Some("DEPLOY") => ReleaseKind::Deploy,
        Some("ROLLBACK") => ReleaseKind::Rollback,
        Some("SITE_DISABLE") => ReleaseKind::SiteDisable,
        other => {
            return Err(unsupported(format!(
                "release {} has unknown type {other:?}",
                wire.name
            )));
        }
    };
    let version = wire.version.map(|version| VersionName(version.name));
    if kind != ReleaseKind::SiteDisable && version.is_none() {
        return Err(unsupported(format!(
            "release {} names no version",
            wire.name
        )));
    }
    Ok(Release {
        name: wire.name,
        kind,
        // A SITE_DISABLE release serves nothing, whatever the API echoes.
        version: if kind == ReleaseKind::SiteDisable {
            None
        } else {
            version
        },
        message: wire.message.filter(|message| !message.is_empty()),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireVersion {
    name: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    config: Option<Value>,
    /// int64 as a JSON string (`"12"`); absent for a version without files.
    #[serde(default)]
    file_count: Option<Value>,
}

fn parse_version(raw: Value) -> Result<HostingVersion, PortError> {
    let wire: WireVersion = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a Hosting version: {err}")))?;
    let status = version_status(&wire.name, wire.status.as_deref())?;
    let file_count = file_count(&wire.name, wire.file_count.as_ref())?;
    let config = match wire.config {
        Some(config) => config_from_wire(&wire.name, config)?,
        None => HostingConfig::default(),
    };
    Ok(HostingVersion {
        name: VersionName(wire.name),
        status,
        config,
        file_count,
    })
}

/// `fileCount` of a version (reserved files included): an int64 sent as a string (proto3 JSON)
/// or, tolerated, a number. A value zcd cannot read is an error, never 0: a config-only copy
/// would drop the files.
fn file_count(version: &str, raw: Option<&Value>) -> Result<u64, PortError> {
    let parsed = match raw {
        None | Some(Value::Null) => return Ok(0),
        Some(Value::String(text)) => text.parse::<u64>().ok(),
        Some(Value::Number(number)) => number.as_u64(),
        Some(_) => None,
    };
    parsed.ok_or_else(|| {
        unsupported(format!(
            "version {version} has an unreadable fileCount {}",
            raw.map(Value::to_string).unwrap_or_default()
        ))
    })
}

// ---------------------------------------------------------------------------------------------
// ServingConfig (strict: unknown fields are Unsupported)
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireConfig {
    #[serde(default)]
    rewrites: Vec<WireRewrite>,
    #[serde(default)]
    redirects: Vec<WireRedirect>,
    #[serde(default)]
    headers: Vec<WireHeader>,
    #[serde(default)]
    clean_urls: Option<bool>,
    #[serde(default)]
    trailing_slash_behavior: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRewrite {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    function: Option<String>,
    #[serde(default)]
    function_region: Option<String>,
    #[serde(default)]
    run: Option<WireRun>,
    #[serde(default)]
    dynamic_links: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRun {
    service_id: String,
    #[serde(default)]
    region: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireRedirect {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    status_code: u16,
    location: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireHeader {
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

fn pattern(
    owner: &str,
    glob: Option<String>,
    regex: Option<String>,
) -> Result<UrlPattern, PortError> {
    match (glob, regex) {
        (Some(glob), None) => Ok(UrlPattern::Glob(glob)),
        (None, Some(regex)) => Ok(UrlPattern::Regex(regex)),
        _ => Err(unsupported(format!(
            "a rule in {owner} needs exactly one of `glob` and `regex`"
        ))),
    }
}

fn config_from_wire(owner: &str, raw: Value) -> Result<HostingConfig, PortError> {
    let wire: WireConfig = serde_json::from_value(raw).map_err(|err| {
        unsupported(format!(
            "the Hosting config of {owner} uses something zcd does not model ({err}); \
             zcd refuses to rewrite it rather than drop rules"
        ))
    })?;
    let rewrites = wire
        .rewrites
        .into_iter()
        .map(|rule| {
            let pattern = pattern(owner, rule.glob, rule.regex)?;
            let target = match (rule.run, rule.path, rule.function, rule.dynamic_links) {
                (Some(run), None, None, None | Some(false)) => RewriteTarget::Run {
                    service_id: run.service_id,
                    region: run.region.unwrap_or_else(|| DEFAULT_RUN_REGION.to_owned()),
                },
                (None, Some(path), None, None | Some(false)) => RewriteTarget::Path(path),
                (None, None, Some(function), None | Some(false)) => RewriteTarget::Function {
                    function,
                    region: rule.function_region,
                },
                (None, None, None, Some(true)) => RewriteTarget::DynamicLinks,
                _ => {
                    return Err(unsupported(format!(
                        "a rewrite in {owner} needs exactly one target"
                    )));
                }
            };
            Ok(Rewrite { pattern, target })
        })
        .collect::<Result<_, PortError>>()?;
    let redirects = wire
        .redirects
        .into_iter()
        .map(|rule| {
            Ok(Redirect {
                pattern: pattern(owner, rule.glob, rule.regex)?,
                location: rule.location,
                status_code: rule.status_code,
            })
        })
        .collect::<Result<_, PortError>>()?;
    let headers = wire
        .headers
        .into_iter()
        .map(|rule| {
            Ok(HeaderRule {
                pattern: pattern(owner, rule.glob, rule.regex)?,
                headers: rule.headers,
            })
        })
        .collect::<Result<_, PortError>>()?;
    let trailing_slash = match wire.trailing_slash_behavior.as_deref() {
        None | Some("TRAILING_SLASH_BEHAVIOR_UNSPECIFIED") => None,
        Some("ADD") => Some(TrailingSlash::Add),
        Some("REMOVE") => Some(TrailingSlash::Remove),
        Some(other) => {
            return Err(unsupported(format!(
                "unknown trailingSlashBehavior `{other}` in {owner}"
            )));
        }
    };
    Ok(HostingConfig {
        rewrites,
        redirects,
        headers,
        clean_urls: wire.clean_urls,
        trailing_slash,
    })
}

fn pattern_to_wire(pattern: &UrlPattern, rule: &mut Map<String, Value>) {
    match pattern {
        UrlPattern::Glob(glob) => rule.insert("glob".into(), json!(glob)),
        UrlPattern::Regex(regex) => rule.insert("regex".into(), json!(regex)),
    };
}

/// Encodes a config as the `ServingConfig` JSON of a version.
fn config_to_wire(config: &HostingConfig) -> Result<Value, PortError> {
    let mut wire = Map::new();
    if !config.rewrites.is_empty() {
        let rewrites = config
            .rewrites
            .iter()
            .map(|rewrite| {
                let mut rule = Map::new();
                pattern_to_wire(&rewrite.pattern, &mut rule);
                match &rewrite.target {
                    RewriteTarget::Run { service_id, region } => {
                        rule.insert(
                            "run".into(),
                            json!({ "serviceId": service_id, "region": region }),
                        );
                    }
                    RewriteTarget::Path(path) => {
                        rule.insert("path".into(), json!(path));
                    }
                    RewriteTarget::Function { function, region } => {
                        rule.insert("function".into(), json!(function));
                        if let Some(region) = region {
                            rule.insert("functionRegion".into(), json!(region));
                        }
                    }
                    RewriteTarget::DynamicLinks => {
                        rule.insert("dynamicLinks".into(), json!(true));
                    }
                }
                Value::Object(rule)
            })
            .collect();
        wire.insert("rewrites".into(), Value::Array(rewrites));
    }
    if !config.redirects.is_empty() {
        let mut redirects = Vec::new();
        for redirect in &config.redirects {
            if !(300..=399).contains(&redirect.status_code) {
                return Err(PortError::InvalidArgument {
                    message: format!("redirect status {} is not 3xx", redirect.status_code),
                });
            }
            let mut rule = Map::new();
            pattern_to_wire(&redirect.pattern, &mut rule);
            rule.insert("statusCode".into(), json!(redirect.status_code));
            rule.insert("location".into(), json!(redirect.location));
            redirects.push(Value::Object(rule));
        }
        wire.insert("redirects".into(), Value::Array(redirects));
    }
    if !config.headers.is_empty() {
        let headers = config
            .headers
            .iter()
            .map(|header| {
                let mut rule = Map::new();
                pattern_to_wire(&header.pattern, &mut rule);
                rule.insert("headers".into(), json!(header.headers));
                Value::Object(rule)
            })
            .collect();
        wire.insert("headers".into(), Value::Array(headers));
    }
    if let Some(clean_urls) = config.clean_urls {
        wire.insert("cleanUrls".into(), json!(clean_urls));
    }
    if let Some(trailing_slash) = config.trailing_slash {
        let value = match trailing_slash {
            TrailingSlash::Add => "ADD",
            TrailingSlash::Remove => "REMOVE",
        };
        wire.insert("trailingSlashBehavior".into(), json!(value));
    }
    Ok(Value::Object(wire))
}

// ---------------------------------------------------------------------------------------------
// Custom domains
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListCustomDomainsPage {
    #[serde(default)]
    custom_domains: Vec<Value>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCustomDomain {
    name: String,
    #[serde(default)]
    host_state: Option<String>,
    #[serde(default)]
    ownership_state: Option<String>,
    #[serde(default)]
    cert: Option<WireCert>,
    #[serde(default)]
    required_dns_updates: Option<WireDnsUpdates>,
    #[serde(default)]
    update_time: Option<String>,
    /// Set once the custom domain is deleted (seen live).
    #[serde(default)]
    delete_time: Option<String>,
    /// When Firebase purges a deleted custom domain (seen live).
    #[serde(default)]
    expire_time: Option<String>,
}

#[derive(Deserialize)]
struct WireCert {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    verification: Option<WireCertVerification>,
}

#[derive(Deserialize)]
struct WireCertVerification {
    #[serde(default)]
    dns: Option<WireDnsUpdates>,
}

#[derive(Deserialize)]
struct WireDnsUpdates {
    #[serde(default)]
    desired: Vec<WireDnsRecordSet>,
    #[serde(default)]
    discovered: Vec<WireDnsRecordSet>,
}

#[derive(Deserialize)]
struct WireDnsRecordSet {
    #[serde(default)]
    records: Vec<WireDnsRecord>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDnsRecord {
    domain_name: String,
    #[serde(rename = "type")]
    kind: String,
    rdata: String,
    #[serde(default)]
    required_action: Option<String>,
}

fn record_kind(kind: &str) -> DnsRecordKind {
    match kind {
        "A" => DnsRecordKind::A,
        "AAAA" => DnsRecordKind::Aaaa,
        "CNAME" => DnsRecordKind::Cname,
        "TXT" => DnsRecordKind::Txt,
        "CAA" => DnsRecordKind::Caa,
        other => DnsRecordKind::Other(other.to_owned()),
    }
}

/// Records Firebase wants added (`requiredAction: "ADD"`): those DNS does not show yet go to
/// `missing`, those it already shows with that value (`discovered`) to `present`. Any other
/// action, `REMOVE` (e.g. a stray AAAA) among them, is never listed as a record to add;
/// `zcd domain` handles AAAA itself.
fn split_records(
    updates: Option<WireDnsUpdates>,
    missing: &mut Vec<RequiredDnsRecord>,
    present: &mut Vec<RequiredDnsRecord>,
) {
    let Some(updates) = updates else { return };
    let discovered: Vec<(String, String, String)> = updates
        .discovered
        .iter()
        .flat_map(|set| &set.records)
        .map(|r| {
            (
                normalize_name(&r.domain_name),
                r.kind.clone(),
                r.rdata.clone(),
            )
        })
        .collect();
    for record in updates.desired.into_iter().flat_map(|set| set.records) {
        if record.required_action.as_deref() != Some("ADD") {
            continue;
        }
        let key = (
            normalize_name(&record.domain_name),
            record.kind.clone(),
            record.rdata.clone(),
        );
        let out = if discovered.contains(&key) {
            &mut *present
        } else {
            &mut *missing
        };
        let wanted = RequiredDnsRecord {
            name: key.0,
            kind: record_kind(&record.kind),
            content: record.rdata,
        };
        if !out.contains(&wanted) {
            out.push(wanted);
        }
    }
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_custom_domain(raw: Value) -> Result<CustomDomain, PortError> {
    let wire: WireCustomDomain = serde_json::from_value(raw)
        .map_err(|err| unsupported(format!("cannot decode a Hosting custom domain: {err}")))?;
    let domain = match wire.name.rsplit_once("/customDomains/") {
        Some((_, domain)) if !domain.is_empty() => domain.to_owned(),
        _ => {
            return Err(unsupported(format!(
                "`{}` is not a custom domain name",
                wire.name
            )));
        }
    };
    let (mut required_records, mut present_records) = (Vec::new(), Vec::new());
    split_records(
        wire.required_dns_updates,
        &mut required_records,
        &mut present_records,
    );
    let (cert_state, cert_dns) = match wire.cert {
        Some(cert) => (cert.state, cert.verification.and_then(|v| v.dns)),
        None => (None, None),
    };
    split_records(cert_dns, &mut required_records, &mut present_records);
    Ok(CustomDomain {
        domain,
        host_state: wire
            .host_state
            .unwrap_or_else(|| "HOST_STATE_UNSPECIFIED".into()),
        ownership_state: wire
            .ownership_state
            .unwrap_or_else(|| "OWNERSHIP_STATE_UNSPECIFIED".into()),
        cert_state: cert_state.unwrap_or_else(|| "CERT_STATE_UNSPECIFIED".into()),
        required_records,
        present_records,
        updated_at: wire.update_time,
        deleted_at: wire.delete_time,
        purge_at: wire.expire_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version_json(config: Value) -> Value {
        json!({"name": "sites/s/versions/v1", "status": "FINALIZED", "config": config})
    }

    #[test]
    fn config_round_trips_through_the_wire_form() {
        let raw = json!({
            "rewrites": [
                {"glob": "/blog/**", "run": {"serviceId": "blog", "region": "europe-west1"}},
                {"regex": "^/api/.*$", "function": "api", "functionRegion": "us-east1"},
                {"glob": "/links/**", "dynamicLinks": true},
                {"glob": "**", "path": "/index.html"}
            ],
            "redirects": [{"glob": "/old", "statusCode": 301, "location": "/new"}],
            "headers": [{"glob": "**/*.js", "headers": {"Cache-Control": "max-age=300"}}],
            "cleanUrls": true,
            "trailingSlashBehavior": "REMOVE"
        });
        let version = parse_version(version_json(raw.clone())).expect("modelled config");
        assert_eq!(version.config.rewrites.len(), 4);
        assert_eq!(version.config.trailing_slash, Some(TrailingSlash::Remove));
        assert_eq!(config_to_wire(&version.config).expect("encode"), raw);
    }

    #[test]
    fn unmodelled_config_is_unsupported_not_dropped() {
        for raw in [
            json!({"i18n": {"root": "/intl"}}),
            json!({"rewrites": [{"glob": "**", "run": {"serviceId": "s", "tag": "cand"}}]}),
            json!({"rewrites": [{"glob": "**", "path": "/a", "function": "f"}]}),
            json!({"rewrites": [{"path": "/a"}]}),
            json!({"trailingSlashBehavior": "SOMETIMES"}),
        ] {
            assert!(
                matches!(
                    parse_version(version_json(raw.clone())),
                    Err(PortError::Unsupported { .. })
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn run_rewrites_default_to_us_central1() {
        let raw = json!({"rewrites": [{"glob": "**", "run": {"serviceId": "s"}}]});
        let version = parse_version(version_json(raw)).expect("config");
        assert_eq!(
            version.config.rewrites[0].target,
            RewriteTarget::Run {
                service_id: "s".into(),
                region: "us-central1".into()
            }
        );
    }

    #[test]
    fn version_names_are_checked() {
        assert_eq!(
            version_path(&VersionName("sites/blog/versions/abc123".into())),
            Ok("sites/blog/versions/abc123".into())
        );
        for bad in [
            "sites/blog",
            "sites/blog/versions/../x",
            "x/blog/versions/1",
            "sites/b/versions/a/b",
        ] {
            assert!(version_path(&VersionName(bad.into())).is_err(), "{bad}");
        }
    }

    #[test]
    fn required_records_skip_what_dns_already_has() {
        let raw = json!({
            "name": "projects/p/sites/s/customDomains/app.example.com",
            "hostState": "HOST_UNHOSTED",
            "requiredDnsUpdates": {
                "desired": [{"records": [
                    {"domainName": "app.example.com.", "type": "A", "rdata": "199.36.158.100", "requiredAction": "ADD"},
                    {"domainName": "app.example.com", "type": "AAAA", "rdata": "2001:db8::1", "requiredAction": "REMOVE"}
                ]}],
                "discovered": []
            },
            "cert": {"state": "CERT_PREPARING", "verification": {"dns": {
                "desired": [{"records": [
                    {"domainName": "_acme-challenge.app.example.com", "type": "TXT", "rdata": "tok", "requiredAction": "ADD"}
                ]}],
                "discovered": [{"records": [
                    {"domainName": "_acme-challenge.app.example.com", "type": "TXT", "rdata": "tok"}
                ]}]
            }}}
        });
        let domain = parse_custom_domain(raw).expect("custom domain");
        assert_eq!(domain.domain, "app.example.com");
        assert_eq!(domain.cert_state, "CERT_PREPARING");
        assert_eq!(
            domain.required_records,
            [RequiredDnsRecord {
                name: "app.example.com".into(),
                kind: DnsRecordKind::A,
                content: "199.36.158.100".into()
            }]
        );
        // The TXT Firebase asks for and finds is listed as in place, not dropped.
        assert_eq!(
            domain.present_records,
            [RequiredDnsRecord {
                name: "_acme-challenge.app.example.com".into(),
                kind: DnsRecordKind::Txt,
                content: "tok".into()
            }]
        );
        assert_eq!(domain.updated_at, None);
    }

    #[test]
    fn a_record_found_with_another_value_is_still_missing() {
        // DNS holds the challenge value of an earlier custom domain of this name.
        let raw = json!({
            "name": "projects/p/sites/s/customDomains/app.example.com",
            "updateTime": "2026-11-28T23:48:37.780758406Z",
            "cert": {"state": "CERT_VALIDATING", "verification": {"dns": {
                "desired": [{"records": [
                    {"domainName": "_acme-challenge.app.example.com", "type": "TXT", "rdata": "new", "requiredAction": "ADD"}
                ]}],
                "discovered": [{"records": [
                    {"domainName": "_acme-challenge.app.example.com.", "type": "TXT", "rdata": "old"}
                ]}]
            }}}
        });
        let domain = parse_custom_domain(raw).expect("custom domain");
        assert_eq!(
            domain.required_records,
            [RequiredDnsRecord {
                name: "_acme-challenge.app.example.com".into(),
                kind: DnsRecordKind::Txt,
                content: "new".into()
            }]
        );
        assert!(domain.present_records.is_empty(), "{domain:?}");
        assert_eq!(
            domain.updated_at.as_deref(),
            Some("2026-11-28T23:48:37.780758406Z")
        );
    }
}
