#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use aws_lc_rs::digest;
use aws_lc_rs::signature::KeyPair as _;
use scryer_media_auth::error::TokenClaim;
use scryer_media_auth::oidc::LogoutRequest;
use scryer_media_auth::oidc::token::{BackChannelLogout, IdTokenExpectations};
use scryer_media_auth::{Error, Secret};
use serde_json::{Value, json};
use support::*;

async fn ready() -> (Idp, EcKey) {
    let idp = Idp::start();
    let key = EcKey::new("key-1");
    idp.ready(&key);
    (idp, key)
}

async fn verify(
    provider: &TestProvider,
    token: &str,
    offset: i64,
) -> Result<BackChannelLogout, Error> {
    provider.verify_logout_token(token, at(offset)).await
}

fn with(mut claims: Value, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Value {
    edit(claims.as_object_mut().unwrap());
    claims
}

fn typed(key: &EcKey, typ: &str, claims: &Value) -> String {
    key.sign_with_header(&json!({"alg": "ES256", "kid": key.kid, "typ": typ}), claims)
}

#[tokio::test]
async fn a_valid_logout_token_returns_subject_session_and_jti() {
    let (idp, key) = ready().await;
    let provider = idp.provider();
    let logout = verify(
        &provider,
        &typed(&key, "logout+jwt", &idp.logout_claims()),
        0,
    )
    .await
    .unwrap();
    assert_eq!(logout.issuer, idp.issuer);
    assert_eq!(logout.subject.as_deref(), Some(SUBJECT));
    assert_eq!(logout.session_id.as_deref(), Some("session-1"));
    assert_eq!(logout.token_id, "jti-0001");
    assert_eq!(logout.require_subject().unwrap(), SUBJECT);
    // Remembered until it could no longer be accepted.
    assert_eq!(logout.remember_until(), now_secs() + 120 + 60);

    for typ in ["application/logout+jwt", "JWT"] {
        verify(&provider, &typed(&key, typ, &idp.logout_claims()), 0)
            .await
            .unwrap();
    }
    verify(
        &provider,
        &key.sign_with_header(
            &json!({"alg": "ES256", "kid": "key-1"}),
            &idp.logout_claims(),
        ),
        0,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn each_back_channel_rule_is_enforced() {
    let (idp, key) = ready().await;
    let provider = idp.provider();
    let base = idp.logout_claims();
    let n = now_secs();
    let event = "http://schemas.openid.net/event/backchannel-logout";
    let cases: Vec<(&str, Value, Error)> = vec![
        (
            "missing events",
            with(base.clone(), |c| {
                c.remove("events");
            }),
            Error::LogoutTokenEventMissing,
        ),
        (
            "events without the logout event",
            with(base.clone(), |c| {
                c.insert("events".into(), json!({"http://example.test/other": {}}));
            }),
            Error::LogoutTokenEventMissing,
        ),
        (
            "logout event that is not an object",
            with(base.clone(), |c| {
                c.insert("events".into(), json!({event: true}));
            }),
            Error::LogoutTokenEventMissing,
        ),
        (
            "nonce present",
            with(base.clone(), |c| {
                c.insert("nonce".into(), "n".into());
            }),
            Error::LogoutTokenNoncePresent,
        ),
        (
            "neither sub nor sid",
            with(base.clone(), |c| {
                c.remove("sub");
                c.remove("sid");
            }),
            Error::LogoutTokenSubjectMissing,
        ),
        (
            "missing jti",
            with(base.clone(), |c| {
                c.remove("jti");
            }),
            Error::TokenClaimMissing {
                claim: TokenClaim::Jti,
            },
        ),
        (
            "empty jti",
            with(base.clone(), |c| {
                c.insert("jti".into(), "".into());
            }),
            Error::TokenClaimInvalid {
                claim: TokenClaim::Jti,
            },
        ),
        (
            "missing exp",
            with(base.clone(), |c| {
                c.remove("exp");
            }),
            Error::TokenClaimMissing {
                claim: TokenClaim::Exp,
            },
        ),
        (
            "expired",
            with(base.clone(), |c| {
                c.insert("exp".into(), (n - 61).into());
            }),
            Error::TokenExpired,
        ),
        (
            "issued long ago",
            with(base.clone(), |c| {
                c.insert("iat".into(), (n - 301).into());
                c.insert("exp".into(), (n + 600).into());
            }),
            Error::TokenTooOld,
        ),
        (
            "issued in the future",
            with(base.clone(), |c| {
                c.insert("iat".into(), (n + 61).into());
            }),
            Error::TokenNotYetValid,
        ),
        (
            "wrong issuer",
            with(base.clone(), |c| {
                c.insert("iss".into(), "https://evil.example.test/".into());
            }),
            Error::TokenIssuerMismatch,
        ),
        (
            "wrong audience",
            with(base.clone(), |c| {
                c.insert("aud".into(), "another-client".into());
            }),
            Error::TokenAudienceMismatch,
        ),
    ];
    for (name, claims, expected) in cases {
        assert_eq!(
            verify(&provider, &typed(&key, "logout+jwt", &claims), 0)
                .await
                .unwrap_err(),
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_session_only_token_is_accepted_but_has_no_subject() {
    let (idp, key) = ready().await;
    let claims = with(idp.logout_claims(), |c| {
        c.remove("sub");
    });
    let logout = verify(&idp.provider(), &typed(&key, "logout+jwt", &claims), 0)
        .await
        .unwrap();
    assert_eq!(logout.subject, None);
    assert_eq!(logout.session_id.as_deref(), Some("session-1"));
    assert_eq!(
        logout.require_subject().unwrap_err(),
        Error::LogoutTokenSessionOnly
    );
}

#[tokio::test]
async fn token_types_are_not_interchangeable() {
    let (idp, key) = ready().await;
    let provider = idp.provider();
    // Another explicit type is not a logout token.
    assert_eq!(
        verify(&provider, &typed(&key, "at+jwt", &idp.logout_claims()), 0)
            .await
            .unwrap_err(),
        Error::TokenTypeRejected
    );
    // An ID token posted as a logout token fails: it carries a nonce and
    // no logout event.
    assert!(
        verify(&provider, &key.sign(&idp.id_claims("n")), 0)
            .await
            .is_err()
    );
    // A logout token offered as an ID token fails on its type.
    let nonce = Secret::new("n");
    let as_id = provider
        .verify_id_token(
            &typed(
                &key,
                "logout+jwt",
                &with(idp.logout_claims(), |c| {
                    c.insert("nonce".into(), "n".into());
                }),
            ),
            &IdTokenExpectations {
                nonce: &nonce,
                access_token: None,
                max_age: None,
                min_auth_time: None,
            },
            now(),
        )
        .await;
    assert_eq!(as_id.unwrap_err(), Error::TokenTypeRejected);
}

#[tokio::test]
async fn logout_signatures_and_algorithms_are_checked() {
    let (idp, _key) = ready().await;
    let provider = idp.provider();
    let impostor = EcKey::new("key-1");
    assert_eq!(
        verify(
            &provider,
            &typed(&impostor, "logout+jwt", &idp.logout_claims()),
            0
        )
        .await
        .unwrap_err(),
        Error::TokenSignatureInvalid
    );
    let hmac = jws(
        &json!({"alg": "HS256", "kid": "key-1", "typ": "logout+jwt"}),
        &idp.logout_claims(),
        |input| hs256(CLIENT_SECRET.as_bytes(), input),
    );
    assert_eq!(
        verify(&provider, &hmac, 0).await.unwrap_err(),
        Error::TokenAlgorithmRejected
    );
}

#[tokio::test]
async fn an_rsa_signed_token_is_verified() {
    let idp = Idp::start();
    idp.mount_discovery(idp.discovery());
    let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let jwk = json!({
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1",
        "n": b64(public.modulus().big_endian_without_leading_zero()),
        "e": b64(public.exponent().big_endian_without_leading_zero()),
    });
    idp.on(
        Method::Get,
        "/jwks",
        Reply::json(200, json!({"keys": [jwk]})),
    );
    let sign = |input: &[u8]| {
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign_digest(
            &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            &digest::digest(&digest::SHA256, input),
            &mut signature,
        )
        .unwrap();
        signature
    };
    let token = jws(
        &json!({"alg": "RS256", "kid": "rsa-1", "typ": "logout+jwt"}),
        &idp.logout_claims(),
        sign,
    );
    verify(&idp.provider(), &token, 0).await.unwrap();
}

#[tokio::test]
async fn the_logout_url_carries_client_and_return_address() {
    let (idp, _key) = ready().await;
    let provider = idp.provider();
    let hint = Secret::new("id-token-0001");
    let url = provider
        .logout_url(
            &LogoutRequest {
                id_token_hint: Some(&hint),
                post_logout_redirect_uri: Some("https://app.example.test/signed-out"),
                state: Some("logout-state"),
            },
            now(),
        )
        .await
        .unwrap();
    assert_eq!(url.path(), "/end-session");
    let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let expected = [
        ("id_token_hint", "id-token-0001"),
        ("client_id", CLIENT_ID),
        (
            "post_logout_redirect_uri",
            "https://app.example.test/signed-out",
        ),
        ("state", "logout-state"),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()));
    assert_eq!(query, expected);

    let bare = provider
        .logout_url(&LogoutRequest::default(), now())
        .await
        .unwrap();
    assert_eq!(
        bare.query(),
        Some(format!("client_id={CLIENT_ID}").as_str())
    );
    assert_eq!(
        provider
            .logout_url(
                &LogoutRequest {
                    post_logout_redirect_uri: Some("signed-out#frag"),
                    ..Default::default()
                },
                now(),
            )
            .await
            .unwrap_err(),
        Error::PostLogoutRedirectInvalid
    );
}

#[tokio::test]
async fn a_provider_without_end_session_cannot_log_out() {
    let idp = Idp::start();
    let mut document = idp.discovery();
    document
        .as_object_mut()
        .unwrap()
        .remove("end_session_endpoint");
    idp.mount_discovery(document);
    assert_eq!(
        idp.provider()
            .logout_url(&LogoutRequest::default(), now())
            .await
            .unwrap_err(),
        Error::LogoutNotSupported
    );
}
