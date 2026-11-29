//! `ArRest` additions: repository listing for the AR size audit and repository
//! IAM for the CI writer role. Synthetic fixtures from the Artifact Registry v1 REST
//! reference; the GET form of `getIamPolicy` is assumed.

mod common;

use serde_json::Value;
use wiremock::Mock;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use zcd_core::ports::{ArApi, CleanupPolicy, PortError, Principal, RepositoryName};
use zcd_gcp::ArRest;

use common::*;

const REPOS: &str = "/v1/projects/zcd-home-4f2a1c/locations/europe-west1/repositories";

fn ar(h: &Harness) -> ArRest {
    ArRest::new(h.client.clone())
}

fn apps() -> RepositoryName {
    RepositoryName {
        project: home(),
        location: "europe-west1".into(),
        repository: "zcd-apps".into(),
    }
}

#[tokio::test]
async fn repositories_of_every_format_are_listed_with_their_sizes() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(REPOS))
        .and(query_param_is_missing("pageToken"))
        .respond_with(replay_synthetic("ar_repositories_list.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(REPOS))
        .and(query_param("pageToken", "repos-page-2"))
        .respond_with(replay_synthetic("ar_repositories_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let listed = ar(&h)
        .list_repositories(&home(), "europe-west1")
        .await
        .expect("listed");
    let summary: Vec<(&str, u64, Option<CleanupPolicy>)> = listed
        .iter()
        .map(|repo| (repo.name.repository.as_str(), repo.size_bytes, repo.cleanup))
        .collect();
    assert_eq!(
        summary,
        [
            (
                "zcd-apps",
                123_456_789,
                Some(CleanupPolicy {
                    keep_count: 2,
                    dry_run: false
                })
            ),
            // Foreign rules do not fail the listing; they are simply not zcd's.
            ("someone-npm", 2048, None),
            ("empty", 0, None),
        ]
    );
    h.server.verify().await;
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn repository_policy_is_read_at_version_3_and_written_with_its_etag() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{REPOS}/zcd-apps:getIamPolicy")))
        .and(query_param("options.requestedPolicyVersion", "3"))
        .respond_with(replay_synthetic("ar_repository_policy.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{REPOS}/zcd-apps:setIamPolicy")))
        .respond_with(replay_synthetic("error_409_aborted.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = ar(&h);
    let mut policy = api.get_repository_policy(&apps()).await.expect("policy");
    assert_eq!(policy.etag.as_deref(), Some("BwYQ1A2B3C4="));
    let ci = Principal(
        "principalSet://iam.googleapis.com/projects/100000000042/locations/global/\
         workloadIdentityPools/zcd-github/attribute.repository/Firsak/blog"
            .into(),
    );
    assert!(policy.add_member("roles/artifactregistry.writer", &ci));
    // A concurrent change answers 409 ABORTED: the caller re-reads.
    assert!(matches!(
        api.set_repository_policy(&apps(), &policy).await,
        Err(PortError::Conflict { .. })
    ));
    h.server.verify().await;
    let sent: Value = h.requests().await[1].body_json().expect("body");
    assert_eq!(sent["policy"]["etag"], "BwYQ1A2B3C4=");
    assert_eq!(sent["policy"]["version"], 3);
    assert_eq!(
        sent["policy"]["bindings"][1]["role"],
        "roles/artifactregistry.writer"
    );
}
