#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use scryer_media_auth::client::ClientAuthMethod;
use scryer_media_auth::oidc::OidcProvider;
use scryer_media_auth::{Endpoint, Error, TransportError};
use serde_json::json;
use support::*;

#[tokio::test]
async fn discovery_accepts_one_trailing_slash_difference_and_endpoints_on_other_hosts() {
    let idp = Idp::start();
    let keys_url = "https://keys.example.net/keys";
    let mut document = idp.discovery();
    // The provider reports the issuer without the slash the operator typed.
    let reported = idp.issuer.trim_end_matches('/').to_string();
    document["issuer"] = reported.clone().into();
    document["jwks_uri"] = keys_url.into();
    idp.mount_discovery(document);

    let metadata = idp.provider().metadata(now()).await.unwrap();
    assert_eq!(metadata.issuer, reported);
    assert_eq!(metadata.jwks_uri.as_str(), keys_url);
    assert_eq!(
        metadata.token_endpoint_auth_method,
        ClientAuthMethod::ClientSecretBasic
    );
}

#[tokio::test]
async fn discovery_refuses_another_issuer() {
    let idp = Idp::start();
    let mut document = idp.discovery();
    document["issuer"] = idp.url("/other/").into();
    idp.mount_discovery(document);
    assert_eq!(
        idp.provider().metadata(now()).await.unwrap_err(),
        Error::DiscoveryIssuerMismatch
    );
}

#[tokio::test]
async fn discovery_refuses_an_oversized_document() {
    let idp = Idp::start();
    idp.on(
        Method::Get,
        "/app/.well-known/openid-configuration",
        Reply::text(200, " ".repeat(300 * 1024)),
    );
    assert_eq!(
        idp.provider().metadata(now()).await.unwrap_err(),
        Error::ResponseTooLarge {
            endpoint: Endpoint::Discovery,
            limit: 256 * 1024
        }
    );
}

#[tokio::test]
async fn discovery_refuses_a_redirect_and_a_non_json_body() {
    let idp = Idp::start();
    idp.on(
        Method::Get,
        "/app/.well-known/openid-configuration",
        Reply::text(302, ""),
    );
    assert_eq!(
        idp.provider().metadata(now()).await.unwrap_err(),
        Error::ProviderHttpStatus {
            endpoint: Endpoint::Discovery,
            status: 302
        }
    );

    let other = Idp::start();
    other.on(
        Method::Get,
        "/app/.well-known/openid-configuration",
        Reply::text(200, "<html>"),
    );
    assert_eq!(
        other.provider().metadata(now()).await.unwrap_err(),
        Error::ResponseMalformed {
            endpoint: Endpoint::Discovery
        }
    );
}

#[tokio::test]
async fn a_failed_fetch_is_not_cached_and_a_good_one_is() {
    let idp = Idp::start();
    idp.once(
        Method::Get,
        "/app/.well-known/openid-configuration",
        Reply::text(503, ""),
    );
    idp.mount_discovery(idp.discovery());
    let provider = idp.provider();

    assert_eq!(
        provider.metadata(now()).await.unwrap_err(),
        Error::ProviderHttpStatus {
            endpoint: Endpoint::Discovery,
            status: 503
        }
    );
    let discovery = "/app/.well-known/openid-configuration";
    // For a short wait after the failure, no request is made.
    assert_eq!(
        provider.metadata(at(4)).await.unwrap_err(),
        Error::ProviderUnavailable {
            endpoint: Endpoint::Discovery
        }
    );
    assert_eq!(idp.requests_to(discovery), 1);
    // After it, a real fetch, and the good answer is kept.
    provider.metadata(at(5)).await.unwrap();
    provider.metadata(at(3604)).await.unwrap();
    assert_eq!(idp.requests_to(discovery), 2);
    // Past its lifetime the document is fetched again.
    provider.metadata(at(3605)).await.unwrap();
    assert_eq!(idp.requests_to(discovery), 3);
    // A clock that went backwards does not keep a document forever.
    provider.metadata(at(-10)).await.unwrap();
    assert_eq!(idp.requests_to(discovery), 4);
}

#[tokio::test]
async fn concurrent_callers_share_one_fetch() {
    let idp = Idp::start();
    idp.mount_discovery(idp.discovery());
    let provider = Arc::new(idp.provider());
    let calls = (0..8).map(|_| {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move { provider.metadata(now()).await })
    });
    for call in calls {
        call.await.unwrap().unwrap();
    }
    assert_eq!(idp.requests_to("/app/.well-known/openid-configuration"), 1);
}

#[tokio::test]
async fn check_fetches_discovery_and_keys_and_names_the_failing_step() {
    let idp = Idp::start();
    idp.mount_discovery(idp.discovery());
    idp.on(
        Method::Get,
        "/jwks",
        Reply::json(
            200,
            json!({"keys": [
                {"kty": "oct", "k": "c2VjcmV0", "kid": "hmac"}
            ]}),
        ),
    );
    let error = idp.provider().check(now()).await.unwrap_err();
    assert_eq!(error, Error::JwksInvalid);
    assert_eq!(error.endpoint(), Some(Endpoint::Jwks));
    assert_eq!(error.reason().code(), "OIDC_JWKS_INVALID");

    let good = Idp::start();
    good.ready(&EcKey::new("k1"));
    good.provider().check(now()).await.unwrap();
}

#[tokio::test]
async fn a_request_without_an_answer_names_its_cause() {
    let endpoint = Endpoint::Discovery;
    for (cause, expected) in [
        (
            TransportError::Unreachable,
            Error::ProviderUnreachable { endpoint },
        ),
        (
            TransportError::AddressRefused,
            Error::ProviderAddressRefused { endpoint },
        ),
        (TransportError::Tls, Error::ProviderTls { endpoint }),
        (TransportError::Timeout, Error::ProviderTimeout { endpoint }),
    ] {
        let idp = Idp::start();
        idp.on(Method::Get, DISCOVERY, Reply::Fail(cause));
        assert_eq!(idp.provider().metadata(now()).await.unwrap_err(), expected);
    }
}

#[test]
fn settings_are_validated() {
    let base = || {
        let mut settings = scryer_media_auth::oidc::ProviderSettings {
            issuer: "https://idp.example.test/app/".into(),
            client_id: CLIENT_ID.into(),
            client_secret: scryer_media_auth::Secret::new(CLIENT_SECRET),
            extra_scopes: vec!["offline_access".into()],
            groups_claim: Default::default(),
        };
        settings.extra_scopes.push("custom:scope".into());
        settings
    };
    OidcProvider::new(base()).unwrap();
    let refuse = |edit: &dyn Fn(&mut scryer_media_auth::oidc::ProviderSettings), error: Error| {
        let mut settings = base();
        edit(&mut settings);
        assert_eq!(OidcProvider::new(settings).unwrap_err(), error);
    };
    refuse(
        &|s| s.issuer = "http://idp.example.test".into(),
        Error::IssuerInvalid,
    );
    refuse(
        &|s| s.issuer = "https://idp.example.test/?a=1".into(),
        Error::IssuerInvalid,
    );
    refuse(&|s| s.client_id = String::new(), Error::ClientIdInvalid);
    refuse(
        &|s| s.client_secret = scryer_media_auth::Secret::new(""),
        Error::ClientSecretInvalid,
    );
    refuse(
        &|s| s.extra_scopes = vec!["two words".into()],
        Error::ScopeInvalid,
    );
}
