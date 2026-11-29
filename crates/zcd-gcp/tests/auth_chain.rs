//! The token chain, driven with static fake sources only (no test fetches a token from
//! the real ADC or gcloud sources). The credentials-env refusal of the real ADC source is tested next to it,
//! in `src/auth.rs`, where the source can be pinned to a location without touching the
//! environment.

use std::sync::Arc;

use zcd_core::ports::{CredentialKind, PortError, TokenSource, TokenSourceInfo};
use zcd_gcp::TokenChain;
use zcd_testkit::{StaticTokenSource, TokenCall};

/// A source whose next `failures` token requests fail (faults are one-shot).
fn broken(message: &str, failures: usize) -> Arc<StaticTokenSource> {
    let source = Arc::new(StaticTokenSource::new("unused"));
    for _ in 0..failures {
        let error = PortError::Unauthenticated {
            message: message.into(),
        };
        source.fail_next(|call| *call == TokenCall::AccessToken, error);
    }
    source
}

fn gcloud_like() -> Arc<StaticTokenSource> {
    Arc::new(
        StaticTokenSource::new("ya29.from-gcloud").with_info(TokenSourceInfo {
            kind: CredentialKind::GcloudCli,
            account: Some("dev@example.com".into()),
            from_credentials_env: false,
        }),
    )
}

#[tokio::test]
async fn falls_back_to_the_next_source_and_sticks_to_it() {
    let adc = broken("Application Default Credentials are not configured", 1);
    let gcloud = gcloud_like();
    let chain = TokenChain::new(vec![adc.clone(), gcloud.clone()]);

    let token = chain.access_token().await.expect("fallback works");
    assert_eq!(token.secret(), "ya29.from-gcloud");
    assert_eq!(chain.selected(), Some(1));
    let info = chain.describe().await.expect("describe");
    assert_eq!(info.kind, CredentialKind::GcloudCli);

    // Later calls go straight to the selected source: one zcd run, one identity.
    chain.access_token().await.expect("second token");
    assert_eq!(adc.token_requests(), 1);
    assert_eq!(gcloud.token_requests(), 2);
}

#[tokio::test]
async fn offline_stops_the_chain() {
    let adc = Arc::new(StaticTokenSource::default());
    adc.fail_next(
        |call| *call == TokenCall::AccessToken,
        PortError::Offline {
            host: "oauth2.googleapis.com".into(),
        },
    );
    let gcloud = gcloud_like();
    let chain = TokenChain::new(vec![adc, gcloud.clone()]);
    assert!(matches!(
        chain.access_token().await,
        Err(PortError::Offline { .. })
    ));
    assert_eq!(gcloud.token_requests(), 0, "gcloud must not run offline");
    assert_eq!(chain.selected(), None);
}

#[tokio::test]
async fn every_failure_is_reported_when_nothing_works() {
    let chain = TokenChain::new(vec![
        // Two failures each: the token request, then the one `describe` makes to pick a source.
        broken("no ADC file", 2),
        broken("gcloud is not installed or not on PATH", 2),
    ]);
    let err = chain.access_token().await.expect_err("nothing works");
    let PortError::Unauthenticated { message } = &err else {
        panic!("unexpected {err:?}");
    };
    assert!(
        message.contains("1) authentication failed: no ADC file"),
        "{message}"
    );
    assert!(
        message.contains("2) authentication failed: gcloud is not installed"),
        "{message}"
    );
    assert!(matches!(
        chain.describe().await,
        Err(PortError::Unauthenticated { .. })
    ));

    let empty = TokenChain::new(Vec::new());
    assert!(matches!(
        empty.access_token().await,
        Err(PortError::Unauthenticated { .. })
    ));
}

#[tokio::test]
async fn a_transient_failure_does_not_switch_identity() {
    // A 503 or timeout from the preferred source must not silently make zcd act as gcloud's
    // account for the rest of the run.
    let adc = Arc::new(StaticTokenSource::new("ya29.from-adc"));
    adc.fail_next(
        |call| *call == TokenCall::AccessToken,
        PortError::Unavailable {
            message: "oauth2.googleapis.com: 503".into(),
        },
    );
    let gcloud = gcloud_like();
    let chain = TokenChain::new(vec![adc.clone(), gcloud.clone()]);

    assert_eq!(
        chain.access_token().await.map(drop),
        Err(PortError::Unavailable {
            message: "oauth2.googleapis.com: 503".into()
        })
    );
    assert_eq!(gcloud.token_requests(), 0);
    assert_eq!(chain.selected(), None);

    // The next attempt (the HTTP layer retries) gets the same identity once it recovers.
    let token = chain.access_token().await.expect("recovered");
    assert_eq!(token.secret(), "ya29.from-adc");
    assert_eq!(chain.selected(), Some(0));
    assert_eq!(gcloud.token_requests(), 0);
}
