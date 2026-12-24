//! Provider metadata (OpenID Connect Discovery 1.0).

use url::Url;

use crate::client::{AuthorizationServer, ClientAuthMethod};
use crate::document::{
    BadField, Object, flag, optional_url, required_string, required_string_list, required_url,
    string_list,
};
use crate::error::{DiscoveryFeature, DiscoveryField, Error};
use crate::http::{SchemeRule, parse_server_url};
use crate::oidc::keys::SigningAlgorithm;
use crate::pkce;

/// The largest discovery document accepted.
pub const DISCOVERY_LIMIT: usize = 256 * 1024;

/// The validated parts of a provider's discovery document that this client
/// uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderMetadata {
    /// The issuer as the provider reports it. Tokens and the `iss` response
    /// parameter must carry exactly this value.
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub jwks_uri: Url,
    pub userinfo_endpoint: Option<Url>,
    /// Where RP-initiated logout goes, when the provider offers it.
    pub end_session_endpoint: Option<Url>,
    /// `None` when the provider does not list its scopes.
    pub scopes_supported: Option<Vec<String>>,
    /// The provider's ID token algorithms that are also allowed here, in the
    /// provider's order. Never empty.
    pub signing_algorithms: Vec<SigningAlgorithm>,
    /// The client authentication chosen for the token endpoint.
    pub token_endpoint_auth_method: ClientAuthMethod,
    /// RFC 9207: every authorization response carries `iss`.
    pub authorization_response_iss_parameter_supported: bool,
    /// The provider can send back-channel logout tokens.
    pub backchannel_logout_supported: bool,
    /// Those tokens carry `sid`.
    pub backchannel_logout_session_supported: bool,
}

impl ProviderMetadata {
    pub fn authorization_server(&self) -> AuthorizationServer {
        AuthorizationServer {
            issuer: Some(self.issuer.clone()),
            iss_parameter_required: self.authorization_response_iss_parameter_supported,
            authorization_endpoint: self.authorization_endpoint.clone(),
            token_endpoint: self.token_endpoint.clone(),
            auth_method: self.token_endpoint_auth_method,
        }
    }

    pub fn supports_scope(&self, scope: &str) -> bool {
        self.scopes_supported
            .as_ref()
            .is_some_and(|scopes| scopes.iter().any(|s| s == scope))
    }
}

/// Validates a configured issuer: `https` (plain `http` for loopback hosts
/// only), no credentials, query or fragment.
pub fn parse_issuer(raw: &str) -> Result<Url, Error> {
    parse_issuer_with(raw, SchemeRule::HttpsUnlessLoopback)
}

/// An issuer whose scheme `rule` allows: no credentials, query or fragment.
pub(crate) fn parse_issuer_with(raw: &str, rule: SchemeRule) -> Result<Url, Error> {
    let url = parse_server_url(raw, rule, Error::IssuerInvalid)?;
    if url.query().is_some() {
        return Err(Error::IssuerInvalid);
    }
    Ok(url)
}

/// Where the discovery document of `issuer` lives (Discovery 1.0 section 4).
pub fn discovery_url(issuer: &str) -> Result<Url, Error> {
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    Url::parse(&format!("{base}/.well-known/openid-configuration"))
        .map_err(|_| Error::IssuerInvalid)
}

/// The configured and reported issuers are the same: identical, or
/// differing by one trailing slash only.
pub fn issuers_match(configured: &str, reported: &str) -> bool {
    configured == reported
        || configured.strip_suffix('/') == Some(reported)
        || reported.strip_suffix('/') == Some(configured)
}

pub(crate) fn parse_metadata(
    configured_issuer: &str,
    body: &Object,
) -> Result<ProviderMetadata, Error> {
    let issuer = required_string(body, DiscoveryField::Issuer)?;
    if !issuers_match(configured_issuer, issuer) {
        return Err(Error::DiscoveryIssuerMismatch);
    }

    let rule = SchemeRule::HttpsUnlessLoopback;
    let authorization_endpoint = required_url(body, DiscoveryField::AuthorizationEndpoint, rule)?;
    let token_endpoint = required_url(body, DiscoveryField::TokenEndpoint, rule)?;
    let jwks_uri = required_url(body, DiscoveryField::JwksUri, rule)?;
    let userinfo_endpoint = optional_url(body, DiscoveryField::UserinfoEndpoint, rule)?;

    let end_session_endpoint = optional_url(body, DiscoveryField::EndSessionEndpoint, rule)?;

    let response_types = required_string_list(body, DiscoveryField::ResponseTypesSupported)?;
    if !response_types.iter().any(|value| value == "code") {
        return Err(Error::DiscoveryUnsupported {
            feature: DiscoveryFeature::CodeResponseType,
        });
    }
    if let Some(modes) = string_list(body, DiscoveryField::ResponseModesSupported)?
        && !modes.iter().any(|mode| mode == "query")
    {
        return Err(Error::DiscoveryUnsupported {
            feature: DiscoveryFeature::QueryResponseMode,
        });
    }
    if let Some(grants) = string_list(body, DiscoveryField::GrantTypesSupported)?
        && !grants.iter().any(|grant| grant == "authorization_code")
    {
        return Err(Error::DiscoveryUnsupported {
            feature: DiscoveryFeature::AuthorizationCodeGrant,
        });
    }
    // PKCE is always sent. A provider that lists its methods must list S256.
    if let Some(methods) = string_list(body, DiscoveryField::CodeChallengeMethodsSupported)?
        && !methods.iter().any(|method| method == pkce::S256)
    {
        return Err(Error::DiscoveryUnsupported {
            feature: DiscoveryFeature::PkceS256,
        });
    }

    let algorithms = required_string_list(body, DiscoveryField::IdTokenSigningAlgValuesSupported)?;
    let mut signing_algorithms = Vec::new();
    for alg in algorithms
        .iter()
        .filter_map(|alg| SigningAlgorithm::from_protocol(alg))
    {
        if !signing_algorithms.contains(&alg) {
            signing_algorithms.push(alg);
        }
    }
    if signing_algorithms.is_empty() {
        return Err(Error::DiscoveryUnsupported {
            feature: DiscoveryFeature::SigningAlgorithm,
        });
    }

    // Discovery 1.0: the default when the list is absent is
    // client_secret_basic.
    let token_endpoint_auth_method =
        match string_list(body, DiscoveryField::TokenEndpointAuthMethodsSupported)? {
            None => ClientAuthMethod::ClientSecretBasic,
            Some(methods) => {
                if methods.iter().any(|m| m == "client_secret_basic") {
                    ClientAuthMethod::ClientSecretBasic
                } else if methods.iter().any(|m| m == "client_secret_post") {
                    ClientAuthMethod::ClientSecretPost
                } else {
                    return Err(Error::DiscoveryUnsupported {
                        feature: DiscoveryFeature::ClientAuthentication,
                    });
                }
            }
        };

    Ok(ProviderMetadata {
        issuer: issuer.to_string(),
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
        userinfo_endpoint,
        end_session_endpoint,
        scopes_supported: string_list(body, DiscoveryField::ScopesSupported)?,
        signing_algorithms,
        token_endpoint_auth_method,
        authorization_response_iss_parameter_supported: flag(
            body,
            DiscoveryField::AuthorizationResponseIssParameterSupported,
        )?,
        backchannel_logout_supported: flag(body, DiscoveryField::BackchannelLogoutSupported)?,
        backchannel_logout_session_supported: flag(
            body,
            DiscoveryField::BackchannelLogoutSessionSupported,
        )?,
    })
}

impl From<BadField> for Error {
    fn from(BadField(field): BadField) -> Self {
        Self::DiscoveryInvalid { field }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Object {
        serde_json::json!({
            "issuer": "https://idp.example.com/app/",
            "authorization_endpoint": "https://idp.example.com/authorize",
            "token_endpoint": "https://tokens.example.net/token",
            "jwks_uri": "https://keys.example.org/jwks",
            "userinfo_endpoint": "https://idp.example.com/userinfo",
            "response_types_supported": ["code", "id_token"],
            "id_token_signing_alg_values_supported": ["HS256", "RS256", "ES256"],
            "scopes_supported": ["openid", "groups"],
        })
        .as_object()
        .cloned()
        .unwrap()
    }

    #[test]
    fn a_complete_document_parses_with_defaults() {
        let metadata = parse_metadata("https://idp.example.com/app", &document()).unwrap();
        assert_eq!(metadata.issuer, "https://idp.example.com/app/");
        assert_eq!(
            metadata.token_endpoint.host_str(),
            Some("tokens.example.net")
        );
        assert_eq!(
            metadata.signing_algorithms,
            vec![SigningAlgorithm::RS256, SigningAlgorithm::ES256]
        );
        assert_eq!(
            metadata.token_endpoint_auth_method,
            ClientAuthMethod::ClientSecretBasic
        );
        assert!(metadata.supports_scope("groups"));
        assert!(!metadata.authorization_response_iss_parameter_supported);
        assert_eq!(metadata.end_session_endpoint, None);
        assert!(!metadata.backchannel_logout_supported);
        assert!(!metadata.backchannel_logout_session_supported);
    }

    #[test]
    fn issuer_comparison_allows_one_trailing_slash_only() {
        assert!(issuers_match("https://a.example/x", "https://a.example/x"));
        assert!(issuers_match("https://a.example/x/", "https://a.example/x"));
        assert!(issuers_match("https://a.example/x", "https://a.example/x/"));
        assert!(!issuers_match(
            "https://a.example/x",
            "https://a.example/x//"
        ));
        assert!(!issuers_match("https://a.example/x", "https://A.example/x"));
        assert!(!issuers_match("https://a.example/x", "https://a.example/y"));
        assert_eq!(
            parse_metadata("https://idp.example.com/other", &document()).unwrap_err(),
            Error::DiscoveryIssuerMismatch
        );
    }

    #[test]
    fn discovery_url_and_issuer_rules() {
        assert_eq!(
            discovery_url("https://a.example/app/").unwrap().as_str(),
            "https://a.example/app/.well-known/openid-configuration"
        );
        assert_eq!(
            discovery_url("https://a.example").unwrap().as_str(),
            "https://a.example/.well-known/openid-configuration"
        );
        parse_issuer("https://a.example/app/").unwrap();
        parse_issuer("http://127.0.0.1:9000").unwrap();
        for bad in [
            "http://a.example",
            "https://a.example/?x=1",
            "https://a.example/#f",
            "a.example",
        ] {
            assert_eq!(
                parse_issuer(bad).unwrap_err(),
                Error::IssuerInvalid,
                "{bad}"
            );
        }
    }

    #[test]
    fn logout_support_is_read_when_announced() {
        let mut doc = document();
        doc.insert(
            "end_session_endpoint".into(),
            "https://idp.example.com/logout".into(),
        );
        doc.insert("backchannel_logout_supported".into(), true.into());
        doc.insert("backchannel_logout_session_supported".into(), true.into());
        let metadata = parse_metadata("https://idp.example.com/app/", &doc).unwrap();
        assert_eq!(
            metadata.end_session_endpoint.unwrap().as_str(),
            "https://idp.example.com/logout"
        );
        assert!(metadata.backchannel_logout_supported);
        assert!(metadata.backchannel_logout_session_supported);
    }

    #[test]
    fn refusals_name_the_failing_field_or_feature() {
        let check = |edit: &dyn Fn(&mut Object), expected: Error| {
            let mut doc = document();
            edit(&mut doc);
            assert_eq!(
                parse_metadata("https://idp.example.com/app/", &doc).unwrap_err(),
                expected
            );
        };
        check(
            &|d| {
                d.remove("token_endpoint");
            },
            Error::DiscoveryInvalid {
                field: DiscoveryField::TokenEndpoint,
            },
        );
        check(
            &|d| {
                d.insert("jwks_uri".into(), "http://keys.example.org/jwks".into());
            },
            Error::DiscoveryInvalid {
                field: DiscoveryField::JwksUri,
            },
        );
        check(
            &|d| {
                d.insert(
                    "response_types_supported".into(),
                    serde_json::json!(["id_token"]),
                );
            },
            Error::DiscoveryUnsupported {
                feature: DiscoveryFeature::CodeResponseType,
            },
        );
        check(
            &|d| {
                d.insert(
                    "code_challenge_methods_supported".into(),
                    serde_json::json!(["plain"]),
                );
            },
            Error::DiscoveryUnsupported {
                feature: DiscoveryFeature::PkceS256,
            },
        );
        check(
            &|d| {
                d.insert(
                    "id_token_signing_alg_values_supported".into(),
                    serde_json::json!(["none", "HS256"]),
                );
            },
            Error::DiscoveryUnsupported {
                feature: DiscoveryFeature::SigningAlgorithm,
            },
        );
        check(
            &|d| {
                d.insert(
                    "token_endpoint_auth_methods_supported".into(),
                    serde_json::json!(["private_key_jwt"]),
                );
            },
            Error::DiscoveryUnsupported {
                feature: DiscoveryFeature::ClientAuthentication,
            },
        );
        check(
            &|d| {
                d.insert("end_session_endpoint".into(), "/logout".into());
            },
            Error::DiscoveryInvalid {
                field: DiscoveryField::EndSessionEndpoint,
            },
        );
        check(
            &|d| {
                d.insert("backchannel_logout_supported".into(), "yes".into());
            },
            Error::DiscoveryInvalid {
                field: DiscoveryField::BackchannelLogoutSupported,
            },
        );
        check(
            &|d| {
                d.insert("backchannel_logout_session_supported".into(), 1.into());
            },
            Error::DiscoveryInvalid {
                field: DiscoveryField::BackchannelLogoutSessionSupported,
            },
        );
        check(
            &|d| {
                d.insert(
                    "authorization_response_iss_parameter_supported".into(),
                    "yes".into(),
                );
            },
            Error::DiscoveryInvalid {
                field: DiscoveryField::AuthorizationResponseIssParameterSupported,
            },
        );
    }

    #[test]
    fn client_secret_post_is_chosen_when_basic_is_not_offered() {
        let mut doc = document();
        doc.insert(
            "token_endpoint_auth_methods_supported".into(),
            serde_json::json!(["private_key_jwt", "client_secret_post"]),
        );
        assert_eq!(
            parse_metadata("https://idp.example.com/app/", &doc)
                .unwrap()
                .token_endpoint_auth_method,
            ClientAuthMethod::ClientSecretPost
        );
    }
}
