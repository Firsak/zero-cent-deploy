//! `FirestoreDataRest` against Firestore API v1 document answers (moving an app's documents to
//! its own project). Synthetic fixtures from the REST reference (assumed shapes); the query by
//! collection group and its orphans follow what was seen live.

mod common;

use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, Request, Respond, ResponseTemplate};
use zcd_core::ports::{DocPath, FirestoreDataApi, PortError};
use zcd_gcp::firestore_data::{FirestoreDataRest, QUERY_PAGE, fields_digest};

use common::*;

const DB: &str = "/v1/projects/zcd-home-4f2a1c/databases/(default)";
const ROOT: &str = "projects/zcd-home-4f2a1c/databases/(default)/documents";
const EXPORT_OPERATION: &str =
    "/v1/projects/zcd-home-4f2a1c/databases/(default)/operations/ASA3NjQ1MjM0OTg";

fn api(h: &Harness) -> FirestoreDataRest {
    FirestoreDataRest::new(h.client.clone())
}

fn doc(path: &str) -> DocPath {
    DocPath(path.into())
}

fn body(request: &Request) -> Value {
    serde_json::from_slice(&request.body).expect("JSON body")
}

#[tokio::test]
async fn documents_are_listed_with_missing_parents_page_by_page() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DB}/documents/posts")))
        .and(query_param("showMissing", "true"))
        .and(query_param("pageSize", "300"))
        .and(query_param("pageToken", "AFTER_P2"))
        .respond_with(replay_synthetic("firestore_documents_list_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{DB}/documents/posts")))
        .and(query_param("showMissing", "true"))
        .respond_with(replay_synthetic("firestore_documents_list_missing.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = api(&h);
    let first = api
        .list_documents(&home(), "(default)", None, "posts", true, None)
        .await
        .expect("listed");
    // `p2-removed` exists only as the parent of a subcollection: listed without fields.
    assert_eq!(first.items, vec![doc("posts/p1"), doc("posts/p2-removed")]);
    assert_eq!(first.next_page_token.as_deref(), Some("AFTER_P2"));
    let second = api
        .list_documents(&home(), "(default)", None, "posts", true, Some("AFTER_P2"))
        .await
        .expect("listed");
    assert_eq!(second.items, vec![doc("posts/p3")]);
    assert_eq!(second.next_page_token, None);
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn subcollections_of_a_document_are_listed_with_encoded_ids() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DB}/documents/users/a%20b%3F/orders")))
        .respond_with(json(
            200,
            json!({"documents": [{"name": format!("{ROOT}/users/a b?/orders/o1")}]}),
        ))
        .expect(1)
        .mount(&h.server)
        .await;
    let page = api(&h)
        .list_documents(
            &home(),
            "(default)",
            Some(&doc("users/a b?")),
            "orders",
            false,
            None,
        )
        .await
        .expect("listed");
    assert_eq!(page.items, vec![doc("users/a b?/orders/o1")]);
    let requests = h.requests().await;
    assert_eq!(query(&requests[0], "showMissing"), None);
}

#[tokio::test]
async fn a_name_outside_the_database_is_refused() {
    let h = Harness::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{DB}/documents/posts")))
        .respond_with(json(
            200,
            json!({"documents": [{"name": "projects/other-proj/databases/(default)/documents/posts/p1"}]}),
        ))
        .mount(&h.server)
        .await;
    let err = api(&h)
        .list_documents(&home(), "(default)", None, "posts", true, None)
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
}

#[tokio::test]
async fn bad_paths_and_ids_are_refused_before_any_request() {
    let h = Harness::start().await;
    let api = api(&h);
    for parent in ["users", "users/a/orders", "users//x"] {
        let err = api
            .list_documents(&home(), "(default)", Some(&doc(parent)), "c", true, None)
            .await
            .expect_err("refused");
        assert!(matches!(err, PortError::InvalidArgument { .. }), "{parent}");
    }
    for collection in ["a/b", "__name__", ""] {
        assert!(
            api.list_documents(&home(), "(default)", None, collection, true, None)
                .await
                .is_err()
        );
    }
    assert!(
        api.list_documents(&home(), "Bad DB", None, "posts", true, None)
            .await
            .is_err()
    );
    assert!(
        api.delete_documents(&home(), "(default)", &[doc("posts")])
            .await
            .is_err()
    );
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn collection_ids_follow_every_page_at_the_root_and_under_a_document() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:listCollectionIds")))
        .and(body_json(json!({"pageSize": 300, "pageToken": "PAGE_2"})))
        .respond_with(replay_synthetic("firestore_collection_ids_page2.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:listCollectionIds")))
        .and(body_json(json!({"pageSize": 300})))
        .respond_with(replay_synthetic("firestore_collection_ids.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents/posts/p1:listCollectionIds")))
        .respond_with(json(200, json!({"collectionIds": ["comments"]})))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = api(&h);
    assert_eq!(
        api.list_collection_ids(&home(), "(default)", None)
            .await
            .expect("listed"),
        vec!["comments", "posts", "users"]
    );
    assert_eq!(
        api.list_collection_ids(&home(), "(default)", Some(&doc("posts/p1")))
            .await
            .expect("listed"),
        vec!["comments"]
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_collection_group_query_finds_every_path_orphans_included() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:runQuery")))
        .and(body_json(json!({"structuredQuery": {
            "from": [{"collectionId": "comments", "allDescendants": true}],
            "select": {"fields": [{"fieldPath": "__name__"}]},
            "limit": QUERY_PAGE,
        }})))
        .respond_with(replay_synthetic("firestore_run_query_group.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let page = api(&h)
        .collection_group_names(&home(), "(default)", "comments", None)
        .await
        .expect("queried");
    // `other/o1` does not exist: an orphan that a walk from the root would not see.
    assert_eq!(
        page.items,
        vec![
            doc("posts/p1/comments/c1"),
            doc("posts/p2-removed/comments/c2"),
            doc("other/o1/comments/x1"),
        ]
    );
    assert_eq!(page.next_page_token, None);
    let requests = h.requests().await;
    assert_eq!(
        requests[0]
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_auth_headers(&requests);
}

/// Answers a full page of names, then (after the cursor) the last one.
struct Pages;

impl Respond for Pages {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let query = &body(request)["structuredQuery"];
        match query.get("startAt") {
            None => json(
                200,
                Value::Array(
                    (0..QUERY_PAGE)
                        .map(|i| json!({"document": {"name": format!("{ROOT}/posts/p{i:04}/comments/c")}}))
                        .collect(),
                ),
            ),
            Some(start) => {
                assert_eq!(start["before"], json!(false), "starts after the cursor");
                assert_eq!(
                    start["values"][0]["referenceValue"],
                    json!(format!("{ROOT}/posts/p0999/comments/c"))
                );
                replay_synthetic("firestore_run_query_empty.json")
            }
        }
    }
}

#[tokio::test]
async fn a_full_page_continues_after_its_last_name() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:runQuery")))
        .respond_with(Pages)
        .expect(2)
        .mount(&h.server)
        .await;
    let api = api(&h);
    let first = api
        .collection_group_names(&home(), "(default)", "comments", None)
        .await
        .expect("page 1");
    assert_eq!(first.items.len(), QUERY_PAGE);
    let token = first.next_page_token.expect("a full page has a next page");
    assert_eq!(token, "posts/p0999/comments/c");
    let second = api
        .collection_group_names(&home(), "(default)", "comments", Some(&token))
        .await
        .expect("page 2");
    assert!(second.items.is_empty());
    assert_eq!(second.next_page_token, None);
}

#[tokio::test]
async fn digests_hash_the_fields_and_report_missing_documents() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:batchGet")))
        .and(body_json(json!({"documents": [
            format!("{ROOT}/posts/p1"),
            format!("{ROOT}/posts/gone"),
        ]})))
        .respond_with(replay_synthetic("firestore_batch_get.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let digests = api(&h)
        .document_digests(&home(), "(default)", &[doc("posts/p1"), doc("posts/gone")])
        .await
        .expect("read");
    // The same fields in another order, with the reference in another project.
    let copy = json!({
        "tags": {"arrayValue": {"values": [{"stringValue": "a"}, {"integerValue": "2"}]}},
        "author": {"referenceValue": "projects/zcd-blog-9f8e7d/databases/(default)/documents/users/u1"},
        "title": {"stringValue": "Hello"},
    });
    assert_eq!(
        digests,
        vec![
            (doc("posts/p1"), Some(fields_digest(&copy))),
            (doc("posts/gone"), None),
        ]
    );
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_document_batch_get_leaves_out_is_an_error() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:batchGet")))
        .respond_with(json(200, json!([{"readTime": "2026-12-13T09:00:00Z"}])))
        .mount(&h.server)
        .await;
    let err = api(&h)
        .document_digests(&home(), "(default)", &[doc("posts/p1")])
        .await
        .expect_err("unanswered");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
}

#[tokio::test]
async fn export_names_the_groups_and_waits_for_the_operation() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}:exportDocuments")))
        .and(body_json(json!({
            "collectionIds": ["comments", "posts"],
            "outputUriPrefix": "gs://zcd-grad-home/firestore/2026-12-13",
        })))
        .respond_with(replay_synthetic("firestore_export_pending.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("GET"))
        .and(path(EXPORT_OPERATION))
        .respond_with(replay_synthetic("firestore_export_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}:exportDocuments")))
        .and(body_json(
            json!({"outputUriPrefix": "gs://zcd-grad-home/all"}),
        ))
        .respond_with(replay_synthetic("firestore_export_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let api = api(&h);
    let groups = vec!["comments".to_owned(), "posts".to_owned()];
    api.export(
        &home(),
        "(default)",
        Some(&groups),
        "gs://zcd-grad-home/firestore/2026-12-13",
    )
    .await
    .expect("exported");
    api.export(&home(), "(default)", None, "gs://zcd-grad-home/all")
        .await
        .expect("exported everything");
    assert_auth_headers(&h.requests().await);
}

#[tokio::test]
async fn a_failed_import_is_the_operation_error() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}:importDocuments")))
        .and(body_json(json!({
            "collectionIds": ["posts"],
            "inputUriPrefix": "gs://zcd-grad-home/firestore/2026-12-13",
        })))
        .respond_with(replay_synthetic("firestore_import_failed.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    let err = api(&h)
        .import(
            &home(),
            "(default)",
            Some(&["posts".to_owned()]),
            "gs://zcd-grad-home/firestore/2026-12-13",
        )
        .await
        .expect_err("failed");
    assert!(matches!(err, PortError::PermissionDenied { .. }), "{err:?}");
}

#[tokio::test]
async fn an_empty_group_list_never_reaches_google() {
    // To Firestore an empty list means every collection: a bulk delete would empty the database.
    let h = Harness::start().await;
    let api = api(&h);
    let err = api
        .bulk_delete(&home(), "(default)", &[])
        .await
        .expect_err("refused");
    assert!(matches!(err, PortError::InvalidArgument { .. }), "{err:?}");
    assert!(
        api.export(&home(), "(default)", Some(&[]), "gs://b/x")
            .await
            .is_err()
    );
    assert!(
        api.import(&home(), "(default)", Some(&[]), "gs://b/x")
            .await
            .is_err()
    );
    assert!(
        api.export(&home(), "(default)", None, "/tmp/x")
            .await
            .is_err()
    );
    assert!(h.requests().await.is_empty());
}

#[tokio::test]
async fn bulk_delete_names_the_groups() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}:bulkDeleteDocuments")))
        .and(body_json(json!({"collectionIds": ["comments", "posts"]})))
        .respond_with(replay_synthetic("firestore_bulk_delete_done.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    api(&h)
        .bulk_delete(
            &home(),
            "(default)",
            &["comments".to_owned(), "posts".to_owned()],
        )
        .await
        .expect("deleted");
    assert_auth_headers(&h.requests().await);
}

/// Answers every batchWrite with one empty (OK) status per write.
struct AllOk;

impl Respond for AllOk {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let writes = body(request)["writes"].as_array().expect("writes").len();
        json(
            200,
            json!({"writeResults": vec![json!({}); writes], "status": vec![json!({}); writes]}),
        )
    }
}

#[tokio::test]
async fn documents_are_deleted_by_path_in_batches_of_500() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:batchWrite")))
        .respond_with(AllOk)
        .expect(2)
        .mount(&h.server)
        .await;
    let paths: Vec<DocPath> = (0..501).map(|i| doc(&format!("posts/p{i}"))).collect();
    api(&h)
        .delete_documents(&home(), "(default)", &paths)
        .await
        .expect("deleted");
    let requests = h.requests().await;
    let sizes: Vec<usize> = requests
        .iter()
        .map(|r| body(r)["writes"].as_array().expect("writes").len())
        .collect();
    assert_eq!(sizes, vec![500, 1]);
    assert_eq!(
        body(&requests[1])["writes"][0],
        json!({"delete": format!("{ROOT}/posts/p500")})
    );
    assert_auth_headers(&requests);
}

#[tokio::test]
async fn a_refused_delete_or_a_short_status_list_is_an_error() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:batchWrite")))
        .respond_with(replay_synthetic("firestore_batch_write_denied.json"))
        .mount(&h.server)
        .await;
    let api = api(&h);
    let err = api
        .delete_documents(&home(), "(default)", &[doc("posts/a"), doc("posts/b")])
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, PortError::PermissionDenied { message } if message.contains("insufficient")),
        "{err:?}"
    );
    let err = api
        .delete_documents(
            &home(),
            "(default)",
            &[doc("posts/a"), doc("posts/b"), doc("posts/c")],
        )
        .await
        .expect_err("short");
    assert!(matches!(err, PortError::Unsupported { .. }), "{err:?}");
}

#[tokio::test]
async fn a_successful_batch_write_fixture_is_accepted() {
    let h = Harness::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{DB}/documents:batchWrite")))
        .respond_with(replay_synthetic("firestore_batch_write_ok.json"))
        .expect(1)
        .mount(&h.server)
        .await;
    api(&h)
        .delete_documents(&home(), "(default)", &[doc("posts/a"), doc("posts/b")])
        .await
        .expect("deleted");
}
