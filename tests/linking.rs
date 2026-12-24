#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use scryer_media_auth::client::{self, ClientConfig, TOKEN_RESPONSE_LIMIT, TokenResponse};
use scryer_media_auth::error::{DiscoveryFeature, DiscoveryField, RegistrationErrorCode};
use scryer_media_auth::linking::{
    self, REGISTRATION_LIMIT, REVOCATION_LIMIT, RegisteredClient, RegistrationRequest,
    SERVER_METADATA_LIMIT, ServerMetadata,
};
use scryer_media_auth::pkce;
use scryer_media_auth::{
    Endpoint, Error, HttpRequest, HttpResponse, HttpTransport, ProviderErrorCode, RandomSource,
    RandomUnavailable, RequestBody, Secret, TransportError,
};
use serde_json::{Value, json};
use url::Url;

const ISSUER: &str = "https://app.example.test:8443/base";
const METADATA: &str = "https://app.example.test:8443/.well-known/oauth-authorization-server/base";
const APPENDED_METADATA: &str =
    "https://app.example.test:8443/base/.well-known/oauth-authorization-server";
const AUTHORIZE: &str = "https://app.example.test:8443/base/oauth/authorize";
const TOKEN: &str = "https://app.example.test:8443/base/oauth/token";
const REGISTER: &str = "https://app.example.test:8443/base/oauth/register";
const REVOKE: &str = "https://app.example.test:8443/base/oauth/revoke";
const REDIRECT_URI: &str = "http://192.0.2.10:9090/link/callback";

fn json_answer(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        content_type: Some("application/json".into()),
        body: body.to_string().into_bytes(),
    }
}

fn oauth_error(status: u16, error: &str) -> HttpResponse {
    json_answer(
        status,
        &json!({"error": error, "error_description": "said\nso"}),
    )
}

fn metadata_document() -> Value {
    metadata_document_of(ISSUER)
}

fn metadata_document_of(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["read", "control", "admin"],
    })
}

struct Grant {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    scope: String,
}

struct Link {
    client_id: String,
    scope: String,
    live: String,
    spent: Vec<String>,
}

#[derive(Default)]
struct State {
    clients: HashMap<String, Vec<String>>,
    codes: HashMap<String, Grant>,
    links: Vec<Link>,
    issued: usize,
    requests: Vec<HttpRequest>,
    /// Answers that replace the server's own, by address.
    canned: HashMap<String, Result<HttpResponse, TransportError>>,
}

impl State {
    fn next(&mut self, kind: &str) -> String {
        self.issued += 1;
        format!("{kind}-{}", self.issued)
    }

    fn register(&mut self, body: &Value) -> HttpResponse {
        assert_eq!(body["token_endpoint_auth_method"], "none");
        assert_eq!(
            body["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(body["response_types"], json!(["code"]));
        let redirect_uris = body["redirect_uris"]
            .as_array()
            .unwrap()
            .iter()
            .map(|uri| uri.as_str().unwrap().to_string())
            .collect();
        let client_id = self.next("client");
        self.clients.insert(client_id.clone(), redirect_uris);
        let mut answer = body.clone();
        answer["client_id"] = client_id.into();
        json_answer(201, &answer)
    }

    fn token(&mut self, form: &BTreeMap<String, String>) -> HttpResponse {
        if !self.clients.contains_key(&form["client_id"]) {
            return oauth_error(401, "invalid_client");
        }
        match form["grant_type"].as_str() {
            "authorization_code" => {
                let Some(grant) = self.codes.remove(&form["code"]) else {
                    return oauth_error(400, "invalid_grant");
                };
                if grant.client_id != form["client_id"]
                    || grant.redirect_uri != form["redirect_uri"]
                    || !pkce::verify_s256(&form["code_verifier"], &grant.challenge)
                {
                    return oauth_error(400, "invalid_grant");
                }
                let live = self.next("refresh");
                self.links.push(Link {
                    client_id: grant.client_id,
                    scope: grant.scope,
                    live,
                    spent: vec![],
                });
                let last = self.links.len() - 1;
                self.answer(last)
            }
            "refresh_token" => {
                let sent = &form["refresh_token"];
                let Some(at) = self
                    .links
                    .iter()
                    .position(|link| link.live == *sent || link.spent.contains(sent))
                else {
                    return oauth_error(400, "invalid_grant");
                };
                if self.links[at].client_id != form["client_id"] || self.links[at].live != *sent {
                    self.links.remove(at);
                    return oauth_error(400, "invalid_grant");
                }
                let fresh = self.next("refresh");
                let spent = std::mem::replace(&mut self.links[at].live, fresh);
                self.links[at].spent.push(spent);
                self.answer(at)
            }
            _ => oauth_error(400, "unsupported_grant_type"),
        }
    }

    fn answer(&mut self, at: usize) -> HttpResponse {
        let access_token = self.next("access");
        json_answer(
            200,
            &json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 900,
                "refresh_token": self.links[at].live,
                "scope": self.links[at].scope,
            }),
        )
    }
}

/// An authorization server that rotates refresh tokens and ends a link when a
/// spent one comes back.
struct AppServer {
    issuer: &'static str,
    /// The one address its metadata is served at.
    metadata: &'static str,
    state: Mutex<State>,
}

impl Default for AppServer {
    fn default() -> Self {
        Self::at(ISSUER, METADATA)
    }
}

#[async_trait]
impl HttpTransport for AppServer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut state = self.state.lock().unwrap();
        state.requests.push(request.clone());
        assert!(request.authorization.is_none(), "a public client only");
        if let Some(answer) = state.canned.get(request.url.as_str()) {
            return answer.clone();
        }
        Ok(match (request.url.as_str(), &request.body) {
            (url, RequestBody::None) if url == self.metadata => {
                json_answer(200, &metadata_document_of(self.issuer))
            }
            (url, body) => match (url.strip_prefix(self.issuer), body) {
                (Some("/oauth/register"), RequestBody::Json(body)) => {
                    state.register(&serde_json::from_str(body).unwrap())
                }
                (Some("/oauth/token"), RequestBody::Form(form)) => state.token(&parse_form(form)),
                (Some("/oauth/revoke"), RequestBody::Form(form)) => {
                    let form = parse_form(form);
                    state.links.retain(|link| link.live != form["token"]);
                    HttpResponse {
                        status: 200,
                        content_type: None,
                        body: vec![],
                    }
                }
                _ => oauth_error(404, "not_found"),
            },
        })
    }
}

impl AppServer {
    fn at(issuer: &'static str, metadata: &'static str) -> Self {
        Self {
            issuer,
            metadata,
            state: Mutex::default(),
        }
    }

    fn requested(&self) -> Vec<String> {
        self.requests().iter().map(|r| r.url.to_string()).collect()
    }

    fn answering(url: &str, answer: Result<HttpResponse, TransportError>) -> Self {
        let server = Self::default();
        server.can(url, answer);
        server
    }

    fn can(&self, url: &str, answer: Result<HttpResponse, TransportError>) {
        self.state.lock().unwrap().canned.insert(url.into(), answer);
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    /// The person approves the request at `url` with `scope`; returns the
    /// callback's query parameters.
    fn approve(&self, url: &Url) -> Vec<(String, String)> {
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let mut state = self.state.lock().unwrap();
        assert!(state.clients[&query["client_id"]].contains(&query["redirect_uri"]));
        assert_eq!(query["code_challenge_method"], "S256");
        let code = state.next("code");
        state.codes.insert(
            code.clone(),
            Grant {
                client_id: query["client_id"].clone(),
                redirect_uri: query["redirect_uri"].clone(),
                challenge: query["code_challenge"].clone(),
                scope: query["scope"].clone(),
            },
        );
        vec![
            ("code".into(), code),
            ("state".into(), query["state"].clone()),
        ]
    }
}

fn parse_form(form: &Secret) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(form.expose().as_bytes())
        .into_owned()
        .collect()
}

struct FixedRandom;

impl RandomSource for FixedRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
        buffer.fill(7);
        Ok(())
    }
}

fn metadata() -> ServerMetadata {
    let url = |raw: &str| Url::parse(raw).unwrap();
    ServerMetadata {
        issuer: ISSUER.into(),
        authorization_endpoint: url(AUTHORIZE),
        token_endpoint: url(TOKEN),
        registration_endpoint: Some(url(REGISTER)),
        revocation_endpoint: Some(url(REVOKE)),
        authorization_response_iss_parameter_supported: false,
    }
}

fn registration<'a>(redirect_uris: &'a [&'a str]) -> RegistrationRequest<'a> {
    RegistrationRequest {
        client_name: "Test client",
        redirect_uris,
        client_uri: None,
        software_id: None,
    }
}

fn public_client() -> ClientConfig {
    ClientConfig::public("client-1", REDIRECT_URI).unwrap()
}

async fn exchange(http: &AppServer) -> Result<TokenResponse, Error> {
    linking::exchange_code(
        http,
        &metadata(),
        &public_client(),
        &Secret::new("code-0001"),
        &Secret::new("v".repeat(43)),
    )
    .await
}

async fn refresh(http: &AppServer) -> Result<TokenResponse, Error> {
    linking::refresh(
        http,
        &metadata(),
        &public_client(),
        &Secret::new("refresh-0001"),
    )
    .await
}

async fn revoke(http: &AppServer) -> Result<(), Error> {
    linking::revoke(
        http,
        &metadata(),
        &public_client(),
        &Secret::new("refresh-0001"),
    )
    .await
}

/// Registers, approves and exchanges a code: a live link.
async fn link(http: &AppServer) -> (ServerMetadata, ClientConfig, TokenResponse) {
    let server = linking::fetch_server_metadata(http, http.issuer)
        .await
        .unwrap();
    let registered = linking::register_client(http, &server, &registration(&[REDIRECT_URI]))
        .await
        .unwrap();
    let client = ClientConfig::public(&registered.client_id, REDIRECT_URI).unwrap();
    let authorization_server = server.authorization_server();
    let start = client::authorization_url(
        &authorization_server,
        &client,
        &["control".into()],
        &[],
        &FixedRandom,
    )
    .unwrap();
    let callback = http.approve(&start.url);
    let code = client::read_callback(&authorization_server, &callback, &start.state).unwrap();
    let tokens = linking::exchange_code(http, &server, &client, &code, &start.code_verifier)
        .await
        .unwrap();
    (server, client, tokens)
}

#[tokio::test]
async fn a_link_is_made_refreshed_and_revoked() {
    let http = AppServer::default();
    let (server, client, tokens) = link(&http).await;
    assert_eq!(tokens.expires_in, Some(900));
    assert_eq!(tokens.scope.as_deref(), Some("control"));
    let first = tokens.refresh_token.clone().unwrap();
    let debug = format!("{tokens:?}");
    assert!(!debug.contains(first.expose()) && !debug.contains(tokens.access_token.expose()));

    let refreshed = linking::refresh(&http, &server, &client, &first)
        .await
        .unwrap();
    let second = refreshed.refresh_token.unwrap();
    assert!(!second.matches(first.expose()));
    assert!(!refreshed.access_token.matches(tokens.access_token.expose()));

    linking::revoke(&http, &server, &client, &second)
        .await
        .unwrap();
    assert!(matches!(
        linking::refresh(&http, &server, &client, &second)
            .await
            .unwrap_err(),
        Error::GrantInvalid { .. }
    ));
    // A token the server no longer knows is revoked all the same.
    linking::revoke(&http, &server, &client, &second)
        .await
        .unwrap();

    for request in http.requests() {
        if let RequestBody::Form(form) = &request.body {
            let form = parse_form(form);
            assert_eq!(form["client_id"], client.client_id());
            assert!(!form.contains_key("client_secret"));
        }
    }
}

#[tokio::test]
async fn a_spent_refresh_token_ends_the_link() {
    let http = AppServer::default();
    let (server, client, tokens) = link(&http).await;
    let spent = tokens.refresh_token.unwrap();
    let live = linking::refresh(&http, &server, &client, &spent)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    for token in [&spent, &live] {
        assert_eq!(
            linking::refresh(&http, &server, &client, token)
                .await
                .unwrap_err(),
            Error::GrantInvalid {
                description: Some("saidso".into())
            }
        );
    }
}

#[tokio::test]
async fn a_code_works_once_and_only_with_its_verifier() {
    let http = AppServer::default();
    let (server, client, _) = link(&http).await;
    let authorization_server = server.authorization_server();
    let start = client::authorization_url(
        &authorization_server,
        &client,
        &["read".into()],
        &[],
        &FixedRandom,
    )
    .unwrap();
    let callback = http.approve(&start.url);
    let code = client::read_callback(&authorization_server, &callback, &start.state).unwrap();
    let wrong = Secret::new("w".repeat(43));
    for verifier in [&wrong, &start.code_verifier] {
        assert!(matches!(
            linking::exchange_code(&http, &server, &client, &code, verifier)
                .await
                .unwrap_err(),
            Error::GrantInvalid { .. }
        ));
    }
}

#[tokio::test]
async fn metadata_is_read_from_the_path_aware_address() {
    let http = AppServer::default();
    let read = linking::fetch_server_metadata(&http, &format!(" {ISSUER} "))
        .await
        .unwrap();
    assert_eq!(read, metadata());
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.as_str(), METADATA);
    assert_eq!(requests[0].limit, SERVER_METADATA_LIMIT);
}

#[tokio::test]
async fn optional_endpoints_may_be_absent() {
    let mut document = metadata_document();
    let fields = document.as_object_mut().unwrap();
    fields.remove("registration_endpoint");
    fields.remove("revocation_endpoint");
    fields.insert(
        "authorization_response_iss_parameter_supported".into(),
        true.into(),
    );
    let http = AppServer::answering(METADATA, Ok(json_answer(200, &document)));
    let server = linking::fetch_server_metadata(&http, ISSUER).await.unwrap();
    assert_eq!(server.registration_endpoint, None);
    assert_eq!(server.revocation_endpoint, None);
    assert!(server.authorization_server().iss_parameter_required);

    assert_eq!(
        linking::register_client(&http, &server, &registration(&[REDIRECT_URI]))
            .await
            .unwrap_err(),
        Error::EndpointNotOffered {
            endpoint: Endpoint::Registration
        }
    );
    assert_eq!(
        linking::revoke(&http, &server, &public_client(), &Secret::new("t"))
            .await
            .unwrap_err(),
        Error::EndpointNotOffered {
            endpoint: Endpoint::Revocation
        }
    );
    assert_eq!(http.requests().len(), 1);
}

#[tokio::test]
async fn each_metadata_refusal_is_distinct() {
    let invalid = |field| Error::ServerMetadataInvalid { field };
    let elsewhere = |field| Error::EndpointOriginMismatch { field };
    let unsupported = |feature| Error::ServerMetadataUnsupported { feature };
    let cases: Vec<(&str, Option<Value>, Error)> = vec![
        ("issuer", None, invalid(DiscoveryField::Issuer)),
        (
            "issuer",
            Some("https://other.example.test/base".into()),
            Error::ServerMetadataIssuerMismatch,
        ),
        (
            "issuer",
            Some(format!("{ISSUER}//").into()),
            Error::ServerMetadataIssuerMismatch,
        ),
        (
            "issuer",
            Some("http://app.example.test:8443/base".into()),
            Error::ServerMetadataIssuerMismatch,
        ),
        (
            "issuer",
            Some("https://app.example.test:8443/Base".into()),
            Error::ServerMetadataIssuerMismatch,
        ),
        (
            "issuer",
            Some("https://app.example.test:8443".into()),
            Error::ServerMetadataIssuerMismatch,
        ),
        (
            "authorization_endpoint",
            None,
            invalid(DiscoveryField::AuthorizationEndpoint),
        ),
        (
            "token_endpoint",
            None,
            invalid(DiscoveryField::TokenEndpoint),
        ),
        (
            "token_endpoint",
            Some("/token".into()),
            invalid(DiscoveryField::TokenEndpoint),
        ),
        (
            "authorization_endpoint",
            Some("https://other.example.test:8443/authorize".into()),
            elsewhere(DiscoveryField::AuthorizationEndpoint),
        ),
        (
            "token_endpoint",
            Some("https://app.example.test/token".into()),
            elsewhere(DiscoveryField::TokenEndpoint),
        ),
        (
            "registration_endpoint",
            Some("https://other.example.test:8443/register".into()),
            elsewhere(DiscoveryField::RegistrationEndpoint),
        ),
        (
            "revocation_endpoint",
            Some("https://other.example.test:8443/revoke".into()),
            elsewhere(DiscoveryField::RevocationEndpoint),
        ),
        (
            "response_types_supported",
            None,
            invalid(DiscoveryField::ResponseTypesSupported),
        ),
        (
            "response_types_supported",
            Some(json!(["token"])),
            unsupported(DiscoveryFeature::CodeResponseType),
        ),
        (
            "code_challenge_methods_supported",
            None,
            unsupported(DiscoveryFeature::PkceS256),
        ),
        (
            "code_challenge_methods_supported",
            Some(json!(["plain"])),
            unsupported(DiscoveryFeature::PkceS256),
        ),
        (
            "code_challenge_methods_supported",
            Some("S256".into()),
            invalid(DiscoveryField::CodeChallengeMethodsSupported),
        ),
    ];
    for (field, value, expected) in cases {
        let mut document = metadata_document();
        match value {
            Some(value) => document[field] = value,
            None => {
                document.as_object_mut().unwrap().remove(field);
            }
        }
        let http = AppServer::answering(METADATA, Ok(json_answer(200, &document)));
        let refused = linking::fetch_server_metadata(&http, ISSUER)
            .await
            .unwrap_err();
        assert_eq!(refused, expected, "{field}");
        assert_eq!(refused.endpoint(), Some(Endpoint::ServerMetadata));
    }
}

#[tokio::test]
async fn an_endpoint_on_another_scheme_is_refused() {
    for (issuer, address, other) in [
        (
            "http://app.example.test:8443",
            "http://app.example.test:8443/.well-known/oauth-authorization-server",
            "https://app.example.test:8443/endpoint",
        ),
        (
            "https://app.example.test:8443",
            "https://app.example.test:8443/.well-known/oauth-authorization-server",
            "http://app.example.test:8443/endpoint",
        ),
    ] {
        for field in [
            DiscoveryField::AuthorizationEndpoint,
            DiscoveryField::TokenEndpoint,
            DiscoveryField::RegistrationEndpoint,
            DiscoveryField::RevocationEndpoint,
        ] {
            let mut document = metadata_document_of(issuer);
            document[field.as_str()] = other.into();
            let http = AppServer::answering(address, Ok(json_answer(200, &document)));
            assert_eq!(
                linking::fetch_server_metadata(&http, issuer)
                    .await
                    .unwrap_err(),
                Error::EndpointOriginMismatch { field },
                "{issuer}"
            );
        }
    }
}

#[tokio::test]
async fn a_plain_http_server_on_any_host_links_end_to_end() {
    for (issuer, metadata) in [
        (
            "http://app.example.test",
            "http://app.example.test/.well-known/oauth-authorization-server",
        ),
        (
            "http://192.0.2.20:9090",
            "http://192.0.2.20:9090/.well-known/oauth-authorization-server",
        ),
        (
            "http://app:9090/base",
            "http://app:9090/base/.well-known/oauth-authorization-server",
        ),
    ] {
        let http = AppServer::at(issuer, metadata);
        let (server, client, tokens) = link(&http).await;
        assert_eq!(server.issuer, issuer);
        let first = tokens.refresh_token.unwrap();
        let second = linking::refresh(&http, &server, &client, &first)
            .await
            .unwrap()
            .refresh_token
            .unwrap();
        linking::revoke(&http, &server, &client, &second)
            .await
            .unwrap();
        assert!(matches!(
            linking::refresh(&http, &server, &client, &second)
                .await
                .unwrap_err(),
            Error::GrantInvalid { .. }
        ));
        assert!(http.requests().iter().all(|r| r.url.scheme() == "http"));
    }
}

#[tokio::test]
async fn a_404_moves_on_to_the_appended_address() {
    let http = AppServer::at(ISSUER, APPENDED_METADATA);
    let read = linking::fetch_server_metadata(&http, ISSUER).await.unwrap();
    assert_eq!(read, metadata());
    assert_eq!(http.requested(), [METADATA, APPENDED_METADATA]);
    assert!(
        http.requests()
            .iter()
            .all(|r| r.limit == SERVER_METADATA_LIMIT)
    );

    // The second answer is the one reported.
    let http = AppServer::answering(METADATA, Ok(oauth_error(404, "not_found")));
    http.can(APPENDED_METADATA, Ok(oauth_error(503, "unavailable")));
    assert_eq!(
        linking::fetch_server_metadata(&http, ISSUER)
            .await
            .unwrap_err(),
        Error::ProviderHttpStatus {
            endpoint: Endpoint::ServerMetadata,
            status: 503,
        }
    );
}

#[tokio::test]
async fn an_issuer_without_a_path_makes_one_request() {
    for issuer in ["https://other.example.test", "https://other.example.test/"] {
        let http = AppServer::default();
        assert_eq!(
            linking::fetch_server_metadata(&http, issuer)
                .await
                .unwrap_err(),
            Error::ProviderHttpStatus {
                endpoint: Endpoint::ServerMetadata,
                status: 404,
            }
        );
        assert_eq!(
            http.requested(),
            ["https://other.example.test/.well-known/oauth-authorization-server"]
        );
    }
}

#[tokio::test]
async fn an_answer_that_is_no_document_moves_on_to_the_appended_address() {
    for answer in [
        oauth_error(302, "moved"),
        oauth_error(401, "unauthorized"),
        oauth_error(404, "not_found"),
        oauth_error(410, "gone"),
        oauth_error(500, "server_error"),
        json_answer(200, &json!([])),
    ] {
        let http = AppServer::at(ISSUER, APPENDED_METADATA);
        http.can(METADATA, Ok(answer));
        linking::fetch_server_metadata(&http, ISSUER).await.unwrap();
        assert_eq!(http.requested(), [METADATA, APPENDED_METADATA]);
    }
}

#[tokio::test]
async fn a_failed_request_or_another_servers_document_ends_the_search() {
    let endpoint = Endpoint::ServerMetadata;
    let mut elsewhere = metadata_document();
    elsewhere["issuer"] = "https://other.example.test/base".into();
    for (answer, expected) in [
        (
            Err(TransportError::Unreachable),
            Error::ProviderUnreachable { endpoint },
        ),
        (
            Err(TransportError::Timeout),
            Error::ProviderTimeout { endpoint },
        ),
        (
            Ok(json_answer(200, &elsewhere)),
            Error::ServerMetadataIssuerMismatch,
        ),
    ] {
        // The appended address would answer.
        let http = AppServer::at(ISSUER, APPENDED_METADATA);
        http.can(METADATA, answer);
        assert_eq!(
            linking::fetch_server_metadata(&http, ISSUER)
                .await
                .unwrap_err(),
            expected
        );
        assert_eq!(http.requested(), [METADATA]);
    }
}

#[tokio::test]
async fn one_trailing_slash_of_issuer_difference_is_accepted() {
    let with_slash = format!("{ISSUER}/");
    for (configured, reported) in [
        (ISSUER, with_slash.as_str()),
        (with_slash.as_str(), ISSUER),
        (with_slash.as_str(), with_slash.as_str()),
    ] {
        let mut document = metadata_document();
        document["issuer"] = reported.into();
        let http = AppServer::answering(METADATA, Ok(json_answer(200, &document)));
        let server = linking::fetch_server_metadata(&http, configured)
            .await
            .unwrap();
        assert_eq!(server.issuer, reported);
    }
}

#[tokio::test]
async fn a_bad_issuer_is_refused_before_any_request() {
    let http = AppServer::default();
    for issuer in [
        "ftp://app.example.test",
        "http://user:password@app.example.test",
        "http://app.example.test/?x=1",
        "app",
        "https://app.example.test/#f",
    ] {
        assert_eq!(
            linking::fetch_server_metadata(&http, issuer)
                .await
                .unwrap_err(),
            Error::IssuerInvalid
        );
    }
    assert!(http.requests().is_empty());
}

#[tokio::test]
async fn registration_sends_the_public_client_metadata() {
    let http = AppServer::default();
    let client_uri = Url::parse("https://client.example.test/").unwrap();
    let registered = linking::register_client(
        &http,
        &metadata(),
        &RegistrationRequest {
            client_uri: Some(&client_uri),
            software_id: Some("test-software"),
            ..registration(&["https://Client.example.test/callback", REDIRECT_URI])
        },
    )
    .await
    .unwrap();
    assert_eq!(
        registered,
        RegisteredClient {
            client_id: "client-1".into()
        }
    );
    linking::register_client(&http, &metadata(), &registration(&[REDIRECT_URI]))
        .await
        .unwrap();
    let bodies: Vec<Value> = http
        .requests()
        .iter()
        .map(|request| match &request.body {
            RequestBody::Json(body) => serde_json::from_str(body).unwrap(),
            RequestBody::None | RequestBody::Form(_) => panic!("JSON was expected"),
        })
        .collect();
    let mut expected = json!({
        "client_name": "Test client",
        "redirect_uris": ["https://client.example.test/callback", REDIRECT_URI],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_uri": "https://client.example.test/",
        "software_id": "test-software",
    });
    assert_eq!(bodies[0], expected);
    let fields = expected.as_object_mut().unwrap();
    fields.remove("client_uri");
    fields.remove("software_id");
    fields.insert("redirect_uris".into(), json!([REDIRECT_URI]));
    assert_eq!(bodies[1], expected);
}

#[tokio::test]
async fn registration_without_a_usable_callback_makes_no_request() {
    let http = AppServer::default();
    for redirect_uris in [&[][..], &["/callback"][..], &[REDIRECT_URI, "app:/cb"][..]] {
        assert_eq!(
            linking::register_client(&http, &metadata(), &registration(redirect_uris))
                .await
                .unwrap_err(),
            Error::RedirectUriInvalid
        );
    }
    assert!(http.requests().is_empty());
}

#[tokio::test]
async fn registration_refusals_are_typed() {
    for (error, code) in [
        (
            "invalid_redirect_uri",
            RegistrationErrorCode::InvalidRedirectUri,
        ),
        (
            "invalid_client_metadata",
            RegistrationErrorCode::InvalidClientMetadata,
        ),
        ("something_new", RegistrationErrorCode::Other),
    ] {
        let http = AppServer::answering(REGISTER, Ok(oauth_error(400, error)));
        assert_eq!(
            linking::register_client(&http, &metadata(), &registration(&[REDIRECT_URI]))
                .await
                .unwrap_err(),
            Error::RegistrationRefused {
                code,
                status: 400,
                description: Some("saidso".into()),
            }
        );
    }
    // 201 is the only success, and a server error is no refusal.
    for status in [200, 500] {
        let answer = json_answer(status, &json!({"client_id": "c", "error": "x"}));
        let http = AppServer::answering(REGISTER, Ok(answer));
        assert_eq!(
            linking::register_client(&http, &metadata(), &registration(&[REDIRECT_URI]))
                .await
                .unwrap_err(),
            Error::ProviderHttpStatus {
                endpoint: Endpoint::Registration,
                status,
            }
        );
    }
}

#[tokio::test]
async fn an_unusable_registration_answer_is_refused() {
    for body in [
        json!({}),
        json!({"client_id": ""}),
        json!({"client_id": " padded "}),
        json!({"client_id": 7}),
        json!({"client_id": "c", "token_endpoint_auth_method": "client_secret_basic"}),
        json!({"client_id": "c", "token_endpoint_auth_method": null}),
    ] {
        let http = AppServer::answering(REGISTER, Ok(json_answer(201, &body)));
        assert_eq!(
            linking::register_client(&http, &metadata(), &registration(&[REDIRECT_URI]))
                .await
                .unwrap_err(),
            Error::RegistrationResponseInvalid,
            "{body}"
        );
    }
}

#[tokio::test]
async fn token_refusals_are_typed() {
    let description = Some("saidso".to_string());
    for (status, error, expected) in [
        (
            400,
            "invalid_grant",
            Error::GrantInvalid {
                description: description.clone(),
            },
        ),
        (
            401,
            "invalid_client",
            Error::ClientRejected {
                endpoint: Endpoint::Token,
            },
        ),
        (
            400,
            "invalid_client",
            Error::ClientRejected {
                endpoint: Endpoint::Token,
            },
        ),
        (
            400,
            "invalid_scope",
            Error::TokenRequestRefused {
                code: ProviderErrorCode::InvalidScope,
                status: 400,
                description: description.clone(),
            },
        ),
        (
            503,
            "invalid_grant",
            Error::ProviderHttpStatus {
                endpoint: Endpoint::Token,
                status: 503,
            },
        ),
    ] {
        let http = AppServer::answering(TOKEN, Ok(oauth_error(status, error)));
        assert_eq!(exchange(&http).await.unwrap_err(), expected);
        assert_eq!(refresh(&http).await.unwrap_err(), expected);
    }
    let http = AppServer::answering(TOKEN, Ok(json_answer(200, &json!({"access_token": "a"}))));
    assert_eq!(
        exchange(&http).await.unwrap_err(),
        Error::TokenResponseInvalid
    );
    assert_eq!(
        refresh(&http).await.unwrap_err(),
        Error::TokenResponseInvalid
    );
}

#[tokio::test]
async fn the_token_forms_carry_exactly_the_grant() {
    let http = AppServer::answering(TOKEN, Ok(oauth_error(400, "invalid_grant")));
    exchange(&http).await.unwrap_err();
    refresh(&http).await.unwrap_err();
    let forms: Vec<_> = http
        .requests()
        .iter()
        .map(|request| match &request.body {
            RequestBody::Form(form) => parse_form(form),
            RequestBody::None | RequestBody::Json(_) => panic!("a form was expected"),
        })
        .collect();
    let form = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    };
    assert_eq!(
        forms,
        [
            form(&[
                ("grant_type", "authorization_code"),
                ("code", "code-0001"),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", &"v".repeat(43)),
                ("client_id", "client-1"),
            ]),
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", "refresh-0001"),
                ("client_id", "client-1"),
            ]),
        ]
    );
}

#[tokio::test]
async fn a_public_client_cannot_use_a_server_that_wants_a_secret() {
    let http = AppServer::default();
    for auth_method in [
        client::ClientAuthMethod::ClientSecretBasic,
        client::ClientAuthMethod::ClientSecretPost,
    ] {
        let server = client::AuthorizationServer {
            auth_method,
            ..metadata().authorization_server()
        };
        assert_eq!(
            client::refresh(&http, &server, &public_client(), &Secret::new("r"))
                .await
                .unwrap_err(),
            Error::ClientSecretInvalid
        );
    }
    assert!(http.requests().is_empty());
}

#[tokio::test]
async fn revocation_accepts_any_200_and_types_its_refusals() {
    let http = AppServer::answering(REVOKE, Ok(json_answer(200, &json!({"error": "ignored"}))));
    revoke(&http).await.unwrap();
    for (status, error, expected) in [
        (
            401,
            "invalid_client",
            Error::ClientRejected {
                endpoint: Endpoint::Revocation,
            },
        ),
        (
            400,
            "unsupported_token_type",
            Error::RevocationRefused {
                code: ProviderErrorCode::UnsupportedTokenType,
                status: 400,
                description: Some("saidso".into()),
            },
        ),
        (
            503,
            "server_error",
            Error::ProviderHttpStatus {
                endpoint: Endpoint::Revocation,
                status: 503,
            },
        ),
    ] {
        let http = AppServer::answering(REVOKE, Ok(oauth_error(status, error)));
        assert_eq!(revoke(&http).await.unwrap_err(), expected);
    }
}

#[tokio::test]
async fn oversized_answers_are_refused_at_every_endpoint() {
    let too_large = |endpoint, limit| Error::ResponseTooLarge { endpoint, limit };
    let oversized = |limit: usize| {
        Ok(HttpResponse {
            status: 200,
            content_type: None,
            body: vec![b' '; limit + 1],
        })
    };
    let http = AppServer::default();
    http.can(METADATA, oversized(SERVER_METADATA_LIMIT));
    http.can(REGISTER, oversized(REGISTRATION_LIMIT));
    http.can(TOKEN, oversized(TOKEN_RESPONSE_LIMIT));
    http.can(REVOKE, oversized(REVOCATION_LIMIT));
    assert_eq!(
        linking::fetch_server_metadata(&http, ISSUER)
            .await
            .unwrap_err(),
        too_large(Endpoint::ServerMetadata, 64 * 1024)
    );
    assert_eq!(
        linking::register_client(&http, &metadata(), &registration(&[REDIRECT_URI]))
            .await
            .unwrap_err(),
        too_large(Endpoint::Registration, 64 * 1024)
    );
    let token = too_large(Endpoint::Token, 1024 * 1024);
    assert_eq!(exchange(&http).await.unwrap_err(), token);
    assert_eq!(refresh(&http).await.unwrap_err(), token);
    assert_eq!(
        revoke(&http).await.unwrap_err(),
        too_large(Endpoint::Revocation, 64 * 1024)
    );
}

#[tokio::test]
async fn an_unanswered_or_unreadable_call_names_its_endpoint() {
    let http = AppServer::default();
    http.can(METADATA, Err(TransportError::Unreachable));
    http.can(REGISTER, Err(TransportError::Timeout));
    http.can(TOKEN, Err(TransportError::Tls));
    http.can(REVOKE, Err(TransportError::AddressRefused));
    assert_eq!(
        linking::fetch_server_metadata(&http, ISSUER)
            .await
            .unwrap_err(),
        Error::ProviderUnreachable {
            endpoint: Endpoint::ServerMetadata
        }
    );
    assert_eq!(
        linking::register_client(&http, &metadata(), &registration(&[REDIRECT_URI]))
            .await
            .unwrap_err(),
        Error::ProviderTimeout {
            endpoint: Endpoint::Registration
        }
    );
    assert_eq!(
        refresh(&http).await.unwrap_err(),
        Error::ProviderTls {
            endpoint: Endpoint::Token
        }
    );
    assert_eq!(
        revoke(&http).await.unwrap_err(),
        Error::ProviderAddressRefused {
            endpoint: Endpoint::Revocation
        }
    );

    http.can(METADATA, Ok(json_answer(200, &json!(["not an object"]))));
    http.can(
        APPENDED_METADATA,
        Ok(json_answer(200, &json!(["not an object"]))),
    );
    assert_eq!(
        linking::fetch_server_metadata(&http, ISSUER)
            .await
            .unwrap_err(),
        Error::ResponseMalformed {
            endpoint: Endpoint::ServerMetadata
        }
    );
    http.can(METADATA, Ok(oauth_error(404, "not_found")));
    http.can(APPENDED_METADATA, Ok(oauth_error(404, "not_found")));
    assert_eq!(
        linking::fetch_server_metadata(&http, ISSUER)
            .await
            .unwrap_err(),
        Error::ProviderHttpStatus {
            endpoint: Endpoint::ServerMetadata,
            status: 404,
        }
    );
}
