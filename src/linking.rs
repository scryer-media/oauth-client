//! Linking this app to another one that is an OAuth 2 authorization server:
//! server metadata (RFC 8414), dynamic registration of a public client
//! (RFC 7591), the token calls with their link-ending refusals typed, and
//! revocation (RFC 7009).
//!
//! The authorization address and the callback are `client::authorization_url`
//! and `client::read_callback`, with a `ClientConfig::public` and
//! `ServerMetadata::authorization_server`.
//!
//! The issuer is an address the caller configured, so plain `http` is accepted
//! on any host.

use url::Url;

use crate::client::{
    self, AuthorizationServer, ClientAuthMethod, ClientConfig, Refusal, TokenResponse,
};
use crate::document::{
    BadField, flag, optional_url, required_string, required_string_list, required_url, string_list,
};
use crate::error::{
    DiscoveryFeature, DiscoveryField, Endpoint, Error, ProviderErrorCode, RegistrationErrorCode,
};
use crate::http::{HttpResponse, HttpTransport, SchemeRule, get, post_form, post_json};
use crate::oidc::metadata::{issuers_match, parse_issuer_with};
use crate::pkce;
use crate::secret::Secret;

/// The largest server metadata document accepted.
pub const SERVER_METADATA_LIMIT: usize = 64 * 1024;
/// The largest registration answer accepted.
pub const REGISTRATION_LIMIT: usize = 64 * 1024;
/// The largest revocation answer accepted. A success needs no body.
pub const REVOCATION_LIMIT: usize = 64 * 1024;

const WELL_KNOWN_PATH: &str = "/.well-known/oauth-authorization-server";

/// The validated parts of an authorization server's metadata that this client
/// uses. Every endpoint is on the issuer's scheme, host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMetadata {
    /// The issuer as the server reports it. The `iss` response parameter must
    /// carry exactly this value.
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub registration_endpoint: Option<Url>,
    pub revocation_endpoint: Option<Url>,
    /// RFC 9207: every authorization response carries `iss`.
    pub authorization_response_iss_parameter_supported: bool,
}

impl ServerMetadata {
    /// The server as the authorization code client needs it, for a public
    /// client.
    pub fn authorization_server(&self) -> AuthorizationServer {
        AuthorizationServer {
            issuer: Some(self.issuer.clone()),
            iss_parameter_required: self.authorization_response_iss_parameter_supported,
            authorization_endpoint: self.authorization_endpoint.clone(),
            token_endpoint: self.token_endpoint.clone(),
            auth_method: ClientAuthMethod::None,
        }
    }
}

/// Where the metadata of `issuer` lives: the well-known path goes between the
/// host and the issuer's own path (RFC 8414 section 3.1).
pub fn server_metadata_url(issuer: &str) -> Result<Url, Error> {
    Ok(inserted_url(&parse_issuer(issuer)?))
}

/// The well-known path after the issuer's own path: where a server behind a
/// proxy at a path prefix can serve its metadata.
pub fn appended_server_metadata_url(issuer: &str) -> Result<Url, Error> {
    Ok(appended_url(&parse_issuer(issuer)?))
}

fn parse_issuer(issuer: &str) -> Result<Url, Error> {
    parse_issuer_with(issuer, SchemeRule::HttpOrHttps)
}

/// The issuer's path without its trailing slash; empty when it has none.
fn issuer_path(issuer: &Url) -> &str {
    let path = issuer.path();
    path.strip_suffix('/').unwrap_or(path)
}

fn inserted_url(issuer: &Url) -> Url {
    let mut url = issuer.clone();
    url.set_path(&format!("{WELL_KNOWN_PATH}{}", issuer_path(issuer)));
    url
}

fn appended_url(issuer: &Url) -> Url {
    let mut url = issuer.clone();
    url.set_path(&format!("{}{WELL_KNOWN_PATH}", issuer_path(issuer)));
    url
}

async fn get_metadata(http: &dyn HttpTransport, url: &Url) -> Result<HttpResponse, Error> {
    get(
        http,
        url,
        Endpoint::ServerMetadata,
        SERVER_METADATA_LIMIT,
        None,
    )
    .await
}

/// Fetches and validates the metadata of `issuer`. It is read from
/// `server_metadata_url`; when that answers 404 and the issuer has a path, from
/// `appended_server_metadata_url`.
///
/// The document must name this issuer (one trailing slash of difference is
/// accepted), offer the `code` response type and PKCE with S256, and keep every
/// endpoint on the issuer's scheme, host and port.
pub async fn fetch_server_metadata(
    http: &dyn HttpTransport,
    issuer: &str,
) -> Result<ServerMetadata, Error> {
    let issuer = issuer.trim();
    let issuer_url = parse_issuer(issuer)?;
    let mut response = get_metadata(http, &inserted_url(&issuer_url)).await?;
    // Under a path prefix the first address is the proxy's own root, which
    // may answer anything. Whatever is not a document there sends the
    // question to the address the server itself can serve.
    let answered = response.status == 200 && response.json_object(Endpoint::ServerMetadata).is_ok();
    if !answered && !issuer_path(&issuer_url).is_empty() {
        response = get_metadata(http, &appended_url(&issuer_url)).await?;
    }
    if response.status != 200 {
        return Err(Error::ProviderHttpStatus {
            endpoint: Endpoint::ServerMetadata,
            status: response.status,
        });
    }
    let body = response.json_object(Endpoint::ServerMetadata)?;

    let invalid = |BadField(field): BadField| Error::ServerMetadataInvalid { field };
    let reported = required_string(&body, DiscoveryField::Issuer).map_err(invalid)?;
    if !issuers_match(issuer, reported) {
        return Err(Error::ServerMetadataIssuerMismatch);
    }
    let on_issuer_origin = |url: Url, field: DiscoveryField| {
        if url.origin() == issuer_url.origin() {
            Ok(url)
        } else {
            Err(Error::EndpointOriginMismatch { field })
        }
    };
    let required = |field: DiscoveryField| {
        on_issuer_origin(
            required_url(&body, field, SchemeRule::HttpOrHttps).map_err(invalid)?,
            field,
        )
    };
    let optional = |field: DiscoveryField| {
        optional_url(&body, field, SchemeRule::HttpOrHttps)
            .map_err(invalid)?
            .map(|url| on_issuer_origin(url, field))
            .transpose()
    };
    let metadata = ServerMetadata {
        issuer: reported.to_string(),
        authorization_endpoint: required(DiscoveryField::AuthorizationEndpoint)?,
        token_endpoint: required(DiscoveryField::TokenEndpoint)?,
        registration_endpoint: optional(DiscoveryField::RegistrationEndpoint)?,
        revocation_endpoint: optional(DiscoveryField::RevocationEndpoint)?,
        authorization_response_iss_parameter_supported: flag(
            &body,
            DiscoveryField::AuthorizationResponseIssParameterSupported,
        )
        .map_err(invalid)?,
    };

    let response_types =
        required_string_list(&body, DiscoveryField::ResponseTypesSupported).map_err(invalid)?;
    if !response_types.iter().any(|value| value == "code") {
        return Err(Error::ServerMetadataUnsupported {
            feature: DiscoveryFeature::CodeResponseType,
        });
    }
    // RFC 8414 section 2: a server that omits the list does not support PKCE.
    let challenge_methods =
        string_list(&body, DiscoveryField::CodeChallengeMethodsSupported).map_err(invalid)?;
    if !challenge_methods.is_some_and(|methods| methods.iter().any(|m| m == pkce::S256)) {
        return Err(Error::ServerMetadataUnsupported {
            feature: DiscoveryFeature::PkceS256,
        });
    }
    Ok(metadata)
}

/// What this client registers itself as. It is always a public client that
/// uses the authorization code and refresh token grants.
#[derive(Debug, Clone, Copy)]
pub struct RegistrationRequest<'a> {
    /// The name the server shows the person who approves the link.
    pub client_name: &'a str,
    /// The callback addresses, at least one, each valid for
    /// `client::parse_redirect_uri`. They are sent in the form the
    /// authorization request later repeats.
    pub redirect_uris: &'a [&'a str],
    pub client_uri: Option<&'a Url>,
    pub software_id: Option<&'a str>,
}

/// A registered public client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredClient {
    pub client_id: String,
}

/// Registers this client at the server (RFC 7591).
pub async fn register_client(
    http: &dyn HttpTransport,
    server: &ServerMetadata,
    request: &RegistrationRequest<'_>,
) -> Result<RegisteredClient, Error> {
    let endpoint = server
        .registration_endpoint
        .as_ref()
        .ok_or(Error::EndpointNotOffered {
            endpoint: Endpoint::Registration,
        })?;
    if request.redirect_uris.is_empty() {
        return Err(Error::RedirectUriInvalid);
    }
    let redirect_uris = request
        .redirect_uris
        .iter()
        .map(|raw| client::parse_redirect_uri(raw).map(String::from))
        .collect::<Result<Vec<String>, Error>>()?;
    let mut body = serde_json::json!({
        "client_name": request.client_name,
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": ClientAuthMethod::None.as_str(),
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    if let Some(client_uri) = request.client_uri {
        body["client_uri"] = client_uri.as_str().into();
    }
    if let Some(software_id) = request.software_id {
        body["software_id"] = software_id.into();
    }

    let response = post_json(
        http,
        endpoint,
        Endpoint::Registration,
        REGISTRATION_LIMIT,
        &body,
    )
    .await?;
    if response.status != 201 {
        if matches!(response.status, 400 | 401 | 403)
            && let Some(refusal) = client::read_refusal(&response, Endpoint::Registration)
        {
            return Err(Error::RegistrationRefused {
                code: RegistrationErrorCode::from_protocol(&refusal.error),
                status: response.status,
                description: refusal.description,
            });
        }
        return Err(Error::ProviderHttpStatus {
            endpoint: Endpoint::Registration,
            status: response.status,
        });
    }

    let body = response.json_object(Endpoint::Registration)?;
    // A server may register something other than what was asked for (RFC 7591
    // section 3.2.1); a client that needs a secret is of no use here.
    match body.get("token_endpoint_auth_method") {
        None => {}
        Some(serde_json::Value::String(method)) if method == ClientAuthMethod::None.as_str() => {}
        Some(_) => return Err(Error::RegistrationResponseInvalid),
    }
    let client_id = body
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::RegistrationResponseInvalid)?;
    match client::parse_client_id(client_id) {
        Ok(parsed) if parsed == client_id => Ok(RegisteredClient { client_id: parsed }),
        Ok(_) | Err(_) => Err(Error::RegistrationResponseInvalid),
    }
}

/// Exchanges the callback's code for the link's first tokens.
/// `Error::GrantInvalid` means the link must be started over;
/// `Error::ClientRejected` means this client must register again.
pub async fn exchange_code(
    http: &dyn HttpTransport,
    server: &ServerMetadata,
    client: &ClientConfig,
    code: &Secret,
    code_verifier: &Secret,
) -> Result<TokenResponse, Error> {
    client::exchange_code(
        http,
        &server.authorization_server(),
        client,
        code,
        code_verifier,
    )
    .await
    .map_err(link_refusal)
}

/// Trades the link's refresh token for new tokens. A server that rotates
/// refresh tokens ends the link when a spent one comes back, so store the
/// token this returns before using the access token, and never run two
/// refreshes of one link at once.
///
/// `Error::GrantInvalid` means the link is gone; `Error::ClientRejected`
/// means this client must register again. Any other error leaves the link's
/// state as it was or unknown.
pub async fn refresh(
    http: &dyn HttpTransport,
    server: &ServerMetadata,
    client: &ClientConfig,
    refresh_token: &Secret,
) -> Result<TokenResponse, Error> {
    client::refresh(http, &server.authorization_server(), client, refresh_token)
        .await
        .map_err(link_refusal)
}

/// Gives the two refusals that end a link their own variants.
fn link_refusal(error: Error) -> Error {
    match error {
        Error::TokenRequestRefused {
            code: ProviderErrorCode::InvalidGrant,
            description,
            ..
        } => Error::GrantInvalid { description },
        Error::TokenRequestRefused {
            code: ProviderErrorCode::InvalidClient,
            ..
        } => Error::ClientRejected {
            endpoint: Endpoint::Token,
        },
        other => other,
    }
}

/// Revokes an access or refresh token (RFC 7009). Any 200 answer is success,
/// also for a token the server no longer knows.
pub async fn revoke(
    http: &dyn HttpTransport,
    server: &ServerMetadata,
    client: &ClientConfig,
    token: &Secret,
) -> Result<(), Error> {
    let endpoint = server
        .revocation_endpoint
        .as_ref()
        .ok_or(Error::EndpointNotOffered {
            endpoint: Endpoint::Revocation,
        })?;
    let response = post_form(
        http,
        endpoint,
        Endpoint::Revocation,
        REVOCATION_LIMIT,
        &[("token", token.expose()), ("client_id", client.client_id())],
        None,
    )
    .await?;
    if response.status == 200 {
        return Ok(());
    }
    if matches!(response.status, 400 | 401)
        && let Some(Refusal { error, description }) =
            client::read_refusal(&response, Endpoint::Revocation)
    {
        return Err(match ProviderErrorCode::from_protocol(&error) {
            ProviderErrorCode::InvalidClient => Error::ClientRejected {
                endpoint: Endpoint::Revocation,
            },
            code => Error::RevocationRefused {
                code,
                status: response.status,
                description,
            },
        });
    }
    Err(Error::ProviderHttpStatus {
        endpoint: Endpoint::Revocation,
        status: response.status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_well_known_path_goes_before_or_after_the_issuer_path() {
        const HOST: &str = "https://app.example.com";
        const WELL_KNOWN: &str = "/.well-known/oauth-authorization-server";
        for (issuer, inserted, appended) in [
            ("", WELL_KNOWN.to_string(), WELL_KNOWN.to_string()),
            ("/", WELL_KNOWN.to_string(), WELL_KNOWN.to_string()),
            (
                ":8443/base/one",
                format!(":8443{WELL_KNOWN}/base/one"),
                format!(":8443/base/one{WELL_KNOWN}"),
            ),
            (
                "/base/",
                format!("{WELL_KNOWN}/base"),
                format!("/base{WELL_KNOWN}"),
            ),
        ] {
            let issuer = format!("{HOST}{issuer}");
            assert_eq!(
                server_metadata_url(&issuer).unwrap().as_str(),
                format!("{HOST}{inserted}")
            );
            assert_eq!(
                appended_server_metadata_url(&issuer).unwrap().as_str(),
                format!("{HOST}{appended}")
            );
        }
        assert_eq!(
            server_metadata_url("http://app:9090").unwrap().as_str(),
            "http://app:9090/.well-known/oauth-authorization-server"
        );
        for bad in [
            "ftp://app.example.com",
            "https://app.example.com/?x=1",
            "app",
        ] {
            assert_eq!(server_metadata_url(bad).unwrap_err(), Error::IssuerInvalid);
            assert_eq!(
                appended_server_metadata_url(bad).unwrap_err(),
                Error::IssuerInvalid
            );
        }
    }
}
