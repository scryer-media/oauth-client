//! The OAuth 2 authorization code client (RFC 6749) with PKCE (RFC 7636)
//! and the `iss` response parameter (RFC 9207).
//!
//! It knows nothing of OpenID Connect. It builds the authorization address,
//! reads the callback, exchanges the code and parses the token response. It
//! stores nothing: the values the caller must keep for the callback come back
//! in `AuthorizationStart`.

use std::collections::HashMap;
use std::fmt;

use url::Url;

use crate::error::{Endpoint, Error, ProviderErrorCode, sanitize_description};
use crate::http::{HttpResponse, HttpTransport, parse_client_url, post_form};
use crate::pkce::{self, RandomSource};
use crate::secret::Secret;

/// The largest token response accepted. ID tokens with many groups are the
/// largest thing it carries.
pub const TOKEN_RESPONSE_LIMIT: usize = 1024 * 1024;
/// The longest client id accepted.
const MAX_CLIENT_ID_LEN: usize = 1024;
/// The longest authorization code accepted from a callback.
const MAX_CODE_LEN: usize = 4096;
/// Random bytes behind a `state` value.
const STATE_RANDOM_BYTES: usize = 32;

/// How the client proves itself at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthMethod {
    /// HTTP Basic with the form-encoded id and secret (RFC 6749 section 2.3.1).
    ClientSecretBasic,
    /// The id and secret in the request body.
    ClientSecretPost,
    /// A public client: the id in the request body, and no secret.
    None,
}

impl ClientAuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::None => "none",
        }
    }
}

/// This client as registered at the provider.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    client_id: String,
    client_secret: Option<Secret>,
    redirect_uri: Url,
}

impl ClientConfig {
    /// A client that holds a secret. `redirect_uri` is where the provider
    /// returns the browser.
    pub fn confidential(
        client_id: &str,
        client_secret: Secret,
        redirect_uri: &str,
    ) -> Result<Self, Error> {
        let client_id = parse_client_id(client_id)?;
        validate_client_secret(&client_secret)?;
        Ok(Self {
            client_id,
            client_secret: Some(client_secret),
            redirect_uri: parse_redirect_uri(redirect_uri)?,
        })
    }

    /// A public client: it holds no secret, and PKCE alone binds the code to
    /// it. It can only talk to a server whose method is
    /// `ClientAuthMethod::None`.
    pub fn public(client_id: &str, redirect_uri: &str) -> Result<Self, Error> {
        Ok(Self {
            client_id: parse_client_id(client_id)?,
            client_secret: None,
            redirect_uri: parse_redirect_uri(redirect_uri)?,
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &Url {
        &self.redirect_uri
    }
}

/// The callback address: absolute `http` or `https`, with a host and without
/// credentials or fragment.
pub fn parse_redirect_uri(raw: &str) -> Result<Url, Error> {
    parse_client_url(raw, Error::RedirectUriInvalid)
}

pub(crate) fn parse_client_id(raw: &str) -> Result<String, Error> {
    let client_id = raw.trim();
    if client_id.is_empty()
        || client_id.len() > MAX_CLIENT_ID_LEN
        || client_id.chars().any(char::is_control)
    {
        return Err(Error::ClientIdInvalid);
    }
    Ok(client_id.to_string())
}

pub(crate) fn validate_client_secret(client_secret: &Secret) -> Result<(), Error> {
    if client_secret.expose().trim().is_empty() {
        return Err(Error::ClientSecretInvalid);
    }
    Ok(())
}

/// The provider as the client needs it.
#[derive(Debug, Clone)]
pub struct AuthorizationServer {
    /// The provider's issuer, compared exactly with a callback's `iss`
    /// parameter (RFC 9207). `None` when the provider has no issuer.
    pub issuer: Option<String>,
    /// The provider announced that every callback carries `iss`.
    pub iss_parameter_required: bool,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub auth_method: ClientAuthMethod,
}

/// Parameters this client sets itself; extra parameters may not repeat them.
const RESERVED_PARAMETERS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
];

/// A started authorization: the address to send the browser to, and what the
/// caller keeps, server-side and single use, until the callback.
pub struct AuthorizationStart {
    pub url: Url,
    pub state: Secret,
    pub code_verifier: Secret,
}

impl fmt::Debug for AuthorizationStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationStart")
            .field("url", &crate::http::RedactedUrl(&self.url))
            .finish_non_exhaustive()
    }
}

/// Validates one scope token (RFC 6749 section 3.3).
pub fn validate_scope(scope: &str) -> Result<(), Error> {
    if scope.is_empty()
        || !scope
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
    {
        return Err(Error::ScopeInvalid);
    }
    Ok(())
}

/// Builds the authorization code request with PKCE S256 and a fresh `state`.
/// `scopes` are sent in order, without duplicates. `extra` adds parameters
/// such as `nonce`; it may not set one this client sets itself.
pub fn authorization_url(
    server: &AuthorizationServer,
    client: &ClientConfig,
    scopes: &[String],
    extra: &[(&str, &str)],
    random: &dyn RandomSource,
) -> Result<AuthorizationStart, Error> {
    let mut unique: Vec<&str> = Vec::with_capacity(scopes.len());
    for scope in scopes {
        validate_scope(scope)?;
        if !unique.contains(&scope.as_str()) {
            unique.push(scope);
        }
    }
    if extra
        .iter()
        .any(|(name, _)| RESERVED_PARAMETERS.contains(name))
    {
        return Err(Error::ScopeInvalid);
    }
    let state = Secret::new(pkce::random_urlsafe(random, STATE_RANDOM_BYTES)?);
    let code_verifier = pkce::generate_verifier(random)?;
    let challenge = pkce::s256_challenge(code_verifier.expose());

    let mut url = server.authorization_endpoint.clone();
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", client.redirect_uri.as_str());
        if !unique.is_empty() {
            query.append_pair("scope", &unique.join(" "));
        }
        query
            .append_pair("state", state.expose())
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", pkce::S256);
        for (name, value) in extra {
            query.append_pair(name, value);
        }
    }
    Ok(AuthorizationStart {
        url,
        state,
        code_verifier,
    })
}

/// Reads the authorization response from the callback's query parameters,
/// already percent-decoded, in the order received.
///
/// Checked in this order: no repeated protocol parameter, `state` is the
/// stored one, `iss` is the provider's (RFC 9207: required when announced,
/// compared whenever present, error responses included), then an error
/// response is refused, then the code is returned.
pub fn read_callback(
    server: &AuthorizationServer,
    params: &[(String, String)],
    expected_state: &Secret,
) -> Result<Secret, Error> {
    let mut seen: HashMap<&str, &str> = HashMap::new();
    for (name, value) in params {
        let name = name.as_str();
        if matches!(
            name,
            "state" | "code" | "iss" | "error" | "error_description" | "error_uri"
        ) && seen.insert(name, value.as_str()).is_some()
        {
            return Err(Error::CallbackMalformed);
        }
    }

    let Some(state) = seen.get("state") else {
        return Err(Error::CallbackMalformed);
    };
    if expected_state.is_empty() || !expected_state.matches(state) {
        return Err(Error::StateMismatch);
    }

    match (seen.get("iss"), server.issuer.as_deref()) {
        (Some(iss), Some(issuer)) if *iss == issuer => {}
        (Some(_), _) => return Err(Error::IssuerParameterMismatch),
        (None, _) if server.iss_parameter_required => {
            return Err(Error::IssuerParameterMissing);
        }
        (None, _) => {}
    }

    if let Some(error) = seen.get("error") {
        return Err(Error::AuthorizationRefused {
            code: ProviderErrorCode::from_protocol(error),
            description: sanitize_description(seen.get("error_description").copied()),
        });
    }

    match seen.get("code") {
        Some(code) if !code.is_empty() && code.len() <= MAX_CODE_LEN => Ok(Secret::new(*code)),
        _ => Err(Error::CallbackMalformed),
    }
}

/// A successful token response (RFC 6749 section 5.1). Fields this client
/// does not interpret stay in `extra`; `Debug` shows only their names.
pub struct TokenResponse {
    pub access_token: Secret,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<Secret>,
    pub scope: Option<String>,
    extra: serde_json::Map<String, serde_json::Value>,
}

impl TokenResponse {
    /// A string field this client does not interpret, such as `id_token`.
    pub fn take_extra_string(&mut self, name: &str) -> Option<Secret> {
        match self.extra.remove(name) {
            Some(serde_json::Value::String(value)) => Some(Secret::new(value)),
            _ => None,
        }
    }

    pub fn has_extra(&self, name: &str) -> bool {
        self.extra.contains_key(name)
    }
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &self.access_token)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &self.refresh_token)
            .field("scope", &self.scope)
            .field("extra", &self.extra.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Exchanges `code` at the token endpoint with the PKCE verifier, the
/// callback address and the client's credentials.
pub async fn exchange_code(
    http: &dyn HttpTransport,
    server: &AuthorizationServer,
    client: &ClientConfig,
    code: &Secret,
    code_verifier: &Secret,
) -> Result<TokenResponse, Error> {
    request_tokens(
        http,
        server,
        client,
        vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", client.redirect_uri.as_str()),
            ("code_verifier", code_verifier.expose()),
        ],
    )
    .await
}

/// Trades `refresh_token` for a new access token (RFC 6749 section 6). An
/// answer without a refresh token leaves the one sent in use; an answer with
/// one replaces it.
pub async fn refresh(
    http: &dyn HttpTransport,
    server: &AuthorizationServer,
    client: &ClientConfig,
    refresh_token: &Secret,
) -> Result<TokenResponse, Error> {
    request_tokens(
        http,
        server,
        client,
        vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose()),
        ],
    )
    .await
}

/// Sends one grant with the client's credentials and reads the answer.
async fn request_tokens<'a>(
    http: &dyn HttpTransport,
    server: &AuthorizationServer,
    client: &'a ClientConfig,
    mut form: Vec<(&'a str, &'a str)>,
) -> Result<TokenResponse, Error> {
    let secret = || {
        client
            .client_secret
            .as_ref()
            .ok_or(Error::ClientSecretInvalid)
    };
    let basic = match server.auth_method {
        ClientAuthMethod::ClientSecretBasic => Some((client.client_id.as_str(), secret()?)),
        ClientAuthMethod::ClientSecretPost => {
            form.push(("client_id", &client.client_id));
            form.push(("client_secret", secret()?.expose()));
            None
        }
        ClientAuthMethod::None => {
            form.push(("client_id", &client.client_id));
            None
        }
    };
    let response = post_form(
        http,
        &server.token_endpoint,
        Endpoint::Token,
        TOKEN_RESPONSE_LIMIT,
        &form,
        basic,
    )
    .await?;

    if response.status != 200 {
        if matches!(response.status, 400 | 401)
            && let Some(refusal) = read_refusal(&response, Endpoint::Token)
        {
            return Err(Error::TokenRequestRefused {
                code: ProviderErrorCode::from_protocol(&refusal.error),
                status: response.status,
                description: refusal.description,
            });
        }
        return Err(Error::ProviderHttpStatus {
            endpoint: Endpoint::Token,
            status: response.status,
        });
    }

    parse_token_response(response.json_object(Endpoint::Token)?)
}

/// An OAuth 2 error body (RFC 6749 section 5.2).
pub(crate) struct Refusal {
    /// The `error` value as sent, still to be read into a typed code.
    pub error: String,
    pub description: Option<String>,
}

pub(crate) fn read_refusal(response: &HttpResponse, endpoint: Endpoint) -> Option<Refusal> {
    let body = response.json_object(endpoint).ok()?;
    let error = body.get("error")?.as_str()?.to_string();
    let description = sanitize_description(
        body.get("error_description")
            .and_then(serde_json::Value::as_str),
    );
    Some(Refusal { error, description })
}

fn parse_token_response(
    mut body: serde_json::Map<String, serde_json::Value>,
) -> Result<TokenResponse, Error> {
    let access_token = match body.remove("access_token") {
        Some(serde_json::Value::String(token)) if !token.is_empty() => Secret::new(token),
        _ => return Err(Error::TokenResponseInvalid),
    };
    let token_type = match body.remove("token_type") {
        Some(serde_json::Value::String(kind)) if kind.eq_ignore_ascii_case("bearer") => kind,
        _ => return Err(Error::TokenResponseInvalid),
    };
    let expires_in = body.remove("expires_in").and_then(|value| value.as_u64());
    let refresh_token = match body.remove("refresh_token") {
        Some(serde_json::Value::String(token)) if !token.is_empty() => Some(Secret::new(token)),
        _ => None,
    };
    let scope = match body.remove("scope") {
        Some(serde_json::Value::String(scope)) => Some(scope),
        _ => None,
    };
    Ok(TokenResponse {
        access_token,
        token_type,
        expires_in,
        refresh_token,
        scope,
        extra: body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkce::RandomUnavailable;

    const REDIRECT_URI: &str = "https://app.example.com/auth/oidc/callback";

    /// Fills with a different byte on every draw.
    #[derive(Default)]
    struct Counting(std::sync::atomic::AtomicU8);

    impl RandomSource for Counting {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            buffer.fill(self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            Ok(())
        }
    }

    fn server(iss_required: bool) -> AuthorizationServer {
        AuthorizationServer {
            issuer: Some("https://idp.example.com".into()),
            iss_parameter_required: iss_required,
            authorization_endpoint: Url::parse("https://idp.example.com/authorize?tenant=a")
                .unwrap(),
            token_endpoint: Url::parse("https://idp.example.com/token").unwrap(),
            auth_method: ClientAuthMethod::ClientSecretBasic,
        }
    }

    fn client() -> ClientConfig {
        ClientConfig::confidential("client-1", Secret::new("s3cret"), REDIRECT_URI).unwrap()
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn authorization_url_carries_pkce_state_and_keeps_existing_query() {
        let start = authorization_url(
            &server(false),
            &client(),
            &["openid".into(), "email".into(), "openid".into()],
            &[("nonce", "n-1")],
            &Counting::default(),
        )
        .unwrap();
        let query: HashMap<_, _> = start.url.query_pairs().into_owned().collect();
        assert_eq!(query["tenant"], "a");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], "client-1");
        assert_eq!(query["redirect_uri"], REDIRECT_URI);
        assert_eq!(query["scope"], "openid email");
        assert_eq!(query["state"], start.state.expose());
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(
            query["code_challenge"],
            pkce::s256_challenge(start.code_verifier.expose())
        );
        assert_eq!(query["nonce"], "n-1");
        assert!(!start.url.as_str().contains(start.code_verifier.expose()));
        let debug = format!("{start:?}");
        for value in [
            start.state.expose(),
            start.code_verifier.expose(),
            "n-1",
            query["code_challenge"].as_str(),
        ] {
            assert!(!debug.contains(value), "{debug}");
        }
        assert!(debug.contains("https://idp.example.com"), "{debug}");
    }

    #[test]
    fn authorization_url_refuses_bad_scopes_and_reserved_extras() {
        for scope in ["", "a b", "a\"b", "a\\b"] {
            assert_eq!(
                authorization_url(
                    &server(false),
                    &client(),
                    &[scope.into()],
                    &[],
                    &Counting::default()
                )
                .unwrap_err(),
                Error::ScopeInvalid
            );
        }
        assert!(
            authorization_url(
                &server(false),
                &client(),
                &[],
                &[("state", "x")],
                &Counting::default()
            )
            .is_err()
        );
    }

    #[test]
    fn client_config_validation() {
        let confidential = |id: &str, secret: &str, redirect_uri: &str| {
            ClientConfig::confidential(id, Secret::new(secret), redirect_uri)
        };
        let long_id = "x".repeat(MAX_CLIENT_ID_LEN + 1);
        for id in [" ", "a\nb", long_id.as_str()] {
            assert_eq!(
                confidential(id, "s", REDIRECT_URI).unwrap_err(),
                Error::ClientIdInvalid
            );
            assert_eq!(
                ClientConfig::public(id, REDIRECT_URI).unwrap_err(),
                Error::ClientIdInvalid
            );
        }
        assert_eq!(
            confidential("id", " ", REDIRECT_URI).unwrap_err(),
            Error::ClientSecretInvalid
        );
        for redirect_uri in [
            "/callback",
            "ftp://app.example.com/callback",
            "https://u:p@app.example.com/callback",
            "https://app.example.com/callback#f",
        ] {
            assert_eq!(
                confidential("id", "s", redirect_uri).unwrap_err(),
                Error::RedirectUriInvalid
            );
            assert_eq!(
                ClientConfig::public("id", redirect_uri).unwrap_err(),
                Error::RedirectUriInvalid
            );
        }
        let client = confidential(" id ", "s3cret", "http://192.168.1.10:8080/callback").unwrap();
        assert_eq!(client.client_id(), "id");
        assert_eq!(
            client.redirect_uri().as_str(),
            "http://192.168.1.10:8080/callback"
        );
        assert!(!format!("{client:?}").contains("s3cret"));
    }

    #[test]
    fn callback_returns_the_code() {
        let state = Secret::new("st");
        let code = read_callback(
            &server(true),
            &pairs(&[
                ("code", "c-1"),
                ("state", "st"),
                ("iss", "https://idp.example.com"),
            ]),
            &state,
        )
        .unwrap();
        assert_eq!(code.expose(), "c-1");
    }

    #[test]
    fn callback_refusals() {
        let state = Secret::new("st");
        let iss = ("iss", "https://idp.example.com");
        let cases: Vec<(Vec<(&str, &str)>, bool, Error)> = vec![
            (vec![("code", "c")], false, Error::CallbackMalformed),
            (
                vec![("code", "c"), ("state", "st"), ("state", "st")],
                false,
                Error::CallbackMalformed,
            ),
            // A repeated code, iss or error could be read one way here and
            // another way by whatever else sees the address.
            (
                vec![("code", "c"), ("code", "d"), ("state", "st")],
                false,
                Error::CallbackMalformed,
            ),
            (
                vec![("code", "c"), ("state", "st"), iss, iss],
                true,
                Error::CallbackMalformed,
            ),
            (
                vec![
                    ("state", "st"),
                    ("error", "access_denied"),
                    ("error", "server_error"),
                ],
                false,
                Error::CallbackMalformed,
            ),
            (
                vec![("code", "c"), ("state", "other")],
                false,
                Error::StateMismatch,
            ),
            (
                vec![("code", "c"), ("state", "st")],
                true,
                Error::IssuerParameterMissing,
            ),
            (
                vec![
                    ("code", "c"),
                    ("state", "st"),
                    ("iss", "https://evil.example.com"),
                ],
                false,
                Error::IssuerParameterMismatch,
            ),
            (
                vec![
                    ("code", "c"),
                    ("state", "st"),
                    ("iss", "https://idp.example.com/"),
                ],
                true,
                Error::IssuerParameterMismatch,
            ),
            (vec![("state", "st"), iss], true, Error::CallbackMalformed),
            (
                vec![("code", ""), ("state", "st"), iss],
                true,
                Error::CallbackMalformed,
            ),
        ];
        for (params, required, expected) in cases {
            assert_eq!(
                read_callback(&server(required), &pairs(&params), &state).unwrap_err(),
                expected,
                "{params:?}"
            );
        }
    }

    #[test]
    fn callback_error_response_is_checked_for_state_and_iss_first() {
        let state = Secret::new("st");
        let refused = read_callback(
            &server(true),
            &pairs(&[
                ("error", "access_denied"),
                ("error_description", "User said\nno"),
                ("state", "st"),
                ("iss", "https://idp.example.com"),
            ]),
            &state,
        )
        .unwrap_err();
        assert_eq!(
            refused,
            Error::AuthorizationRefused {
                code: ProviderErrorCode::AccessDenied,
                description: Some("User saidno".into()),
            }
        );
        assert_eq!(
            read_callback(
                &server(true),
                &pairs(&[("error", "access_denied"), ("state", "st")]),
                &state,
            )
            .unwrap_err(),
            Error::IssuerParameterMissing
        );
        assert_eq!(
            read_callback(
                &server(false),
                &pairs(&[("error", "access_denied"), ("state", "x")]),
                &state,
            )
            .unwrap_err(),
            Error::StateMismatch
        );
    }

    #[test]
    fn token_response_parsing() {
        let parse =
            |value: serde_json::Value| parse_token_response(value.as_object().cloned().unwrap());
        let mut ok = parse(serde_json::json!({
            "access_token": "at", "token_type": "bearer", "expires_in": 300,
            "id_token": "a.b.c", "refresh_token": "rt"
        }))
        .unwrap();
        assert_eq!(ok.expires_in, Some(300));
        let debug = format!("{ok:?}");
        assert!(!debug.contains("a.b.c") && !debug.contains("rt\"") && debug.contains("id_token"));
        assert_eq!(ok.take_extra_string("id_token").unwrap().expose(), "a.b.c");

        for bad in [
            serde_json::json!({"token_type": "Bearer"}),
            serde_json::json!({"access_token": "", "token_type": "Bearer"}),
            serde_json::json!({"access_token": "at"}),
            serde_json::json!({"access_token": "at", "token_type": "mac"}),
        ] {
            assert_eq!(parse(bad).unwrap_err(), Error::TokenResponseInvalid);
        }
    }
}
