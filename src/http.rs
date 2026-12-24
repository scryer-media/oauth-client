//! The one seam to the network, and the address rules every provider URL
//! follows.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use url::Url;

use crate::error::{Endpoint, Error};
use crate::secret::Secret;

/// The time bound suggested for one whole request, connection included.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// One request to the provider.
#[derive(Clone)]
pub struct HttpRequest {
    pub url: Url,
    pub body: RequestBody,
    /// The whole `Authorization` header value.
    pub authorization: Option<Secret>,
    /// The largest answer body to read, in bytes.
    pub limit: usize,
}

#[derive(Clone)]
pub enum RequestBody {
    /// A GET.
    None,
    /// A POST of an `application/x-www-form-urlencoded` body.
    Form(Secret),
    /// A POST of an `application/json` body.
    Json(String),
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("url", &RedactedUrl(&self.url))
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Why a request got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    /// No route, no name, no connection, or a connection that broke.
    Unreachable,
    /// The provider's address is private and private addresses are not allowed.
    AddressRefused,
    /// The provider's certificate was refused.
    Tls,
    Timeout,
    /// The answer body is larger than the request's `limit`.
    TooLarge,
}

/// Sends one bounded request to the provider. An implementation sends
/// `Accept: application/json` and the content type its body variant names,
/// follows no redirect, never turns certificate checks off, bounds each
/// request in time (`DEFAULT_TIMEOUT` fits), and reads at most `limit` bytes
/// of the answer.
#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
}

pub(crate) async fn get(
    http: &dyn HttpTransport,
    url: &Url,
    endpoint: Endpoint,
    limit: usize,
    bearer: Option<&Secret>,
) -> Result<HttpResponse, Error> {
    send(
        http,
        HttpRequest {
            url: url.clone(),
            body: RequestBody::None,
            authorization: bearer.map(|token| Secret::new(format!("Bearer {}", token.expose()))),
            limit,
        },
        endpoint,
    )
    .await
}

pub(crate) async fn post_form(
    http: &dyn HttpTransport,
    url: &Url,
    endpoint: Endpoint,
    limit: usize,
    form: &[(&str, &str)],
    basic: Option<(&str, &Secret)>,
) -> Result<HttpResponse, Error> {
    let authorization = basic.map(|(user, password)| {
        // RFC 6749 section 2.3.1: both parts are form-encoded first.
        let credentials = format!(
            "{}:{}",
            form_encode_component(user),
            form_encode_component(password.expose())
        );
        Secret::new(format!("Basic {}", STANDARD.encode(credentials)))
    });
    send(
        http,
        HttpRequest {
            url: url.clone(),
            body: RequestBody::Form(Secret::new(form_encode(form))),
            authorization,
            limit,
        },
        endpoint,
    )
    .await
}

pub(crate) async fn post_json(
    http: &dyn HttpTransport,
    url: &Url,
    endpoint: Endpoint,
    limit: usize,
    body: &serde_json::Value,
) -> Result<HttpResponse, Error> {
    send(
        http,
        HttpRequest {
            url: url.clone(),
            body: RequestBody::Json(body.to_string()),
            authorization: None,
            limit,
        },
        endpoint,
    )
    .await
}

async fn send(
    http: &dyn HttpTransport,
    request: HttpRequest,
    endpoint: Endpoint,
) -> Result<HttpResponse, Error> {
    let limit = request.limit;
    let response = http.send(request).await.map_err(|error| match error {
        TransportError::Unreachable => Error::ProviderUnreachable { endpoint },
        TransportError::AddressRefused => Error::ProviderAddressRefused { endpoint },
        TransportError::Tls => Error::ProviderTls { endpoint },
        TransportError::Timeout => Error::ProviderTimeout { endpoint },
        TransportError::TooLarge => Error::ResponseTooLarge { endpoint, limit },
    })?;
    if response.body.len() > limit {
        return Err(Error::ResponseTooLarge { endpoint, limit });
    }
    Ok(response)
}

impl HttpResponse {
    /// The body as a JSON object, or `ResponseMalformed`.
    pub(crate) fn json_object(
        &self,
        endpoint: Endpoint,
    ) -> Result<serde_json::Map<String, serde_json::Value>, Error> {
        match serde_json::from_slice(&self.body) {
            Ok(serde_json::Value::Object(map)) => Ok(map),
            Ok(_) | Err(_) => Err(Error::ResponseMalformed { endpoint }),
        }
    }

    pub(crate) fn content_type_is(&self, media_type: &str) -> bool {
        self.content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(media_type))
        })
    }
}

/// `application/x-www-form-urlencoded` serialisation of `pairs`.
pub(crate) fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                form_encode_component(key),
                form_encode_component(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn form_encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Whether `url`'s host is `localhost` or a loopback address.
pub(crate) fn is_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Which schemes a server address may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemeRule {
    /// `https`, or plain `http` on a loopback host: identity providers.
    HttpsUnlessLoopback,
    /// `http` or `https` on any host: a linked app, whose address the caller
    /// configured.
    HttpOrHttps,
}

/// A server address: absolute, no credentials, no fragment, and a scheme that
/// `rule` allows.
pub(crate) fn parse_server_url(raw: &str, rule: SchemeRule, error: Error) -> Result<Url, Error> {
    let url = parse_client_url(raw, error.clone())?;
    let allowed = match rule {
        SchemeRule::HttpsUnlessLoopback => url.scheme() == "https" || is_loopback_host(&url),
        // `parse_client_url` accepts these two only.
        SchemeRule::HttpOrHttps => true,
    };
    if allowed { Ok(url) } else { Err(error) }
}

/// An address of this client (the callback): absolute `http` or
/// `https`, no credentials, no fragment.
pub(crate) fn parse_client_url(raw: &str, error: Error) -> Result<Url, Error> {
    match Url::parse(raw.trim()) {
        Ok(url)
            if matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none() =>
        {
            Ok(url)
        }
        Ok(_) | Err(_) => Err(error),
    }
}

/// A URL for `Debug` output: its query, which can carry `state`, `nonce`
/// or a PKCE challenge, is left out.
pub(crate) struct RedactedUrl<'a>(pub &'a Url);

impl std::fmt::Debug for RedactedUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = self.0;
        write!(f, "{}://{}", url.scheme(), url.host_str().unwrap_or(""))?;
        if let Some(port) = url.port() {
            write!(f, ":{port}")?;
        }
        f.write_str(url.path())?;
        if url.query().is_some() {
            f.write_str("?<redacted>")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_follows_the_urlencoded_rules() {
        assert_eq!(
            form_encode(&[("a b", "c&d=e"), ("x", "é~/")]),
            "a+b=c%26d%3De&x=%C3%A9%7E%2F"
        );
    }

    #[test]
    fn the_scheme_rule_decides_on_plain_http_only() {
        use SchemeRule::{HttpOrHttps, HttpsUnlessLoopback};
        let parse = |raw, rule| parse_server_url(raw, rule, Error::EndpointInvalid);
        for good in [
            "https://idp.example.com/a",
            "http://127.0.0.1:9000/a",
            "http://[::1]:9000/a",
            "http://localhost/a",
        ] {
            parse(good, HttpsUnlessLoopback).unwrap();
            parse(good, HttpOrHttps).unwrap();
        }
        for plain in ["http://idp.example.com/a", "http://192.0.2.1/a"] {
            assert!(parse(plain, HttpsUnlessLoopback).is_err());
            parse(plain, HttpOrHttps).unwrap();
        }
        for bad in [
            "https://u:p@idp.example.com/a",
            "http://u:p@idp.example.com/a",
            "https://idp.example.com/a#x",
            "ftp://idp.example.com/a",
            "/relative",
        ] {
            assert!(parse(bad, HttpsUnlessLoopback).is_err());
            assert!(parse(bad, HttpOrHttps).is_err());
        }
    }
}
