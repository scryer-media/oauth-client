//! One OpenID Connect provider: it caches the discovery document and the key
//! set, holds no sign-in state, and returns verified facts.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::DecodingKey;
use tokio::sync::Mutex;
use url::Url;

use crate::client::{self, ClientConfig};
use crate::error::{Endpoint, Error};
use crate::http::{HttpTransport, get, parse_client_url};
use crate::oidc::claims::{GroupsClaim, GroupsClaimName, VerifiedIdentity};
use crate::oidc::keys::{JWKS_LIMIT, KeySet, SigningAlgorithm};
use crate::oidc::metadata::{self, DISCOVERY_LIMIT, ProviderMetadata};
use crate::oidc::token::{self, BackChannelLogout, IdTokenClaims, IdTokenExpectations};
use crate::pkce::RandomSource;
use crate::secret::Secret;

/// How long a fetched discovery document is used, in seconds.
pub const METADATA_TTL_SECS: i64 = 60 * 60;
/// How long a fetched key set is used, in seconds.
pub const JWKS_TTL_SECS: i64 = 60 * 60;
/// The shortest time between two key set fetches made because a token named
/// an unknown key, in seconds.
pub const JWKS_MIN_REFRESH_SECS: i64 = 60;
/// After a failed discovery or key set fetch, how long no new fetch of that
/// document is made, in seconds. Callers in that window get
/// `Error::ProviderUnavailable` without a request.
pub const FETCH_RETRY_AFTER_SECS: i64 = 5;
/// How long past its fetch a key set is still used while refreshing it
/// fails, in seconds, so an outage does not stop tokens signed with keys
/// already held from verifying.
pub const JWKS_MAX_STALE_SECS: i64 = 24 * 60 * 60;
/// The largest UserInfo answer accepted.
pub const USERINFO_LIMIT: usize = 1024 * 1024;
/// Random bytes behind a `nonce`.
const NONCE_RANDOM_BYTES: usize = 32;

/// Scopes always requested.
const BASE_SCOPES: [&str; 3] = ["openid", "profile", "email"];
/// Requested when the provider lists it.
const GROUPS_SCOPE: &str = "groups";

/// The settings of one provider, as the operator entered them.
#[derive(Debug, Clone)]
pub struct ProviderSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Secret,
    pub extra_scopes: Vec<String>,
    pub groups_claim: GroupsClaimName,
}

/// The `prompt` values a sign-in can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    Login,
    Consent,
    SelectAccount,
}

impl Prompt {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Consent => "consent",
            Self::SelectAccount => "select_account",
        }
    }
}

/// Options for one sign-in. Confirming a protected change uses
/// `prompt: Some(Prompt::Login)`, `max_age: Some(0)` and `min_auth_time`
/// set to when the request began, so a sign-in from before it is refused
/// even when the provider ignores `prompt` and `max_age`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignInOptions {
    pub prompt: Option<Prompt>,
    pub max_age: Option<u64>,
    /// The earliest acceptable `auth_time`, in Unix seconds.
    pub min_auth_time: Option<i64>,
}

/// Whether the caller reads the groups claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupsUse {
    Needed,
    NotNeeded,
}

/// Whether the caller reads the name, user name and email address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileUse {
    Needed,
    NotNeeded,
}

/// What the caller reads of the identity. UserInfo is asked only when the ID
/// token lacks something that is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityNeeds {
    pub groups: GroupsUse,
    pub profile: ProfileUse,
}

impl IdentityNeeds {
    fn lacking_in(self, identity: &VerifiedIdentity) -> bool {
        let groups = match self.groups {
            GroupsUse::Needed => identity.groups == GroupsClaim::Absent,
            GroupsUse::NotNeeded => false,
        };
        let profile = match self.profile {
            ProfileUse::Needed => identity.lacks_profile(),
            ProfileUse::NotNeeded => false,
        };
        groups || profile
    }
}

/// A started sign-in.
pub struct SignInStart {
    /// Where to send the browser.
    pub url: Url,
    /// What the caller keeps, on the server and single use, until the
    /// callback.
    pub pending: PendingSignIn,
}

impl std::fmt::Debug for SignInStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignInStart")
            .field("url", &crate::http::RedactedUrl(&self.url))
            .field("pending", &self.pending)
            .finish()
    }
}

/// The values of a started sign-in that the callback is checked against.
#[derive(Debug, Clone)]
pub struct PendingSignIn {
    pub state: Secret,
    pub nonce: Secret,
    pub code_verifier: Secret,
    /// The callback address sent to the provider; the code exchange repeats it.
    pub redirect_uri: Url,
    pub max_age: Option<u64>,
    pub min_auth_time: Option<i64>,
}

/// A completed sign-in.
#[derive(Debug)]
pub struct SignIn {
    pub identity: VerifiedIdentity,
    /// The raw ID token, for `id_token_hint` at logout.
    pub id_token: Secret,
}

/// The parts of an RP-initiated logout request (RP-Initiated Logout 1.0).
#[derive(Debug, Clone, Copy, Default)]
pub struct LogoutRequest<'a> {
    pub id_token_hint: Option<&'a Secret>,
    pub post_logout_redirect_uri: Option<&'a str>,
    pub state: Option<&'a str>,
}

struct Cached<T> {
    fetched_at: i64,
    value: T,
}

impl<T> Cached<T> {
    fn fresh(&self, now: i64, ttl: i64) -> bool {
        now >= self.fetched_at && now - self.fetched_at < ttl
    }
}

/// Whether a fetch that failed at `failed_at` still holds off a new one.
fn backing_off(failed_at: Option<i64>, now: i64) -> bool {
    failed_at.is_some_and(|failed| now >= failed && now - failed < FETCH_RETRY_AFTER_SECS)
}

#[derive(Default)]
struct MetadataCache {
    entry: Option<Cached<Arc<ProviderMetadata>>>,
    failed_at: Option<i64>,
}

#[derive(Default)]
struct KeyCache {
    set: Option<Cached<(Url, Arc<KeySet>)>>,
    /// When the last fetch that returned (with keys or an error) was made.
    last_fetch: Option<i64>,
    failed_at: Option<i64>,
}

impl KeyCache {
    /// The held set for `jwks_uri` if it is no older than `max_age`.
    fn held(&self, jwks_uri: &Url, now: i64, max_age: i64) -> Option<Arc<KeySet>> {
        self.set
            .as_ref()
            .filter(|entry| entry.fresh(now, max_age) && entry.value.0 == *jwks_uri)
            .map(|entry| Arc::clone(&entry.value.1))
    }
}

/// One OpenID Connect provider.
pub struct OidcProvider {
    issuer: String,
    client_id: String,
    client_secret: Secret,
    extra_scopes: Vec<String>,
    groups_claim: GroupsClaimName,
    metadata: Mutex<MetadataCache>,
    keys: Mutex<KeyCache>,
}

impl std::fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcProvider")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl OidcProvider {
    pub fn new(settings: ProviderSettings) -> Result<Self, Error> {
        metadata::parse_issuer(&settings.issuer)?;
        for scope in &settings.extra_scopes {
            client::validate_scope(scope)?;
        }
        let client_id = client::parse_client_id(&settings.client_id)?;
        client::validate_client_secret(&settings.client_secret)?;
        Ok(Self {
            issuer: settings.issuer.trim().to_string(),
            client_id,
            client_secret: settings.client_secret,
            extra_scopes: settings.extra_scopes,
            groups_claim: settings.groups_claim,
            metadata: Mutex::new(MetadataCache::default()),
            keys: Mutex::new(KeyCache::default()),
        })
    }

    /// The provider's metadata, from the cache while it is fresh. Concurrent
    /// callers share one fetch. A failed fetch is never kept as a result; for
    /// `FETCH_RETRY_AFTER_SECS` after it, callers get
    /// `Error::ProviderUnavailable` without a request.
    pub async fn metadata(
        &self,
        http: &dyn HttpTransport,
        now: SystemTime,
    ) -> Result<Arc<ProviderMetadata>, Error> {
        let now = unix(now);
        let mut cache = self.metadata.lock().await;
        if let Some(entry) = cache.entry.as_ref()
            && entry.fresh(now, METADATA_TTL_SECS)
        {
            return Ok(Arc::clone(&entry.value));
        }
        if backing_off(cache.failed_at, now) {
            return Err(Error::ProviderUnavailable {
                endpoint: Endpoint::Discovery,
            });
        }
        self.refresh_metadata(http, now, &mut cache).await
    }

    /// Fetches discovery and the key set afresh, for a settings check, even
    /// inside a retry wait. The error names the failing step through
    /// `Error::endpoint`.
    pub async fn check(
        &self,
        http: &dyn HttpTransport,
        now: SystemTime,
    ) -> Result<Arc<ProviderMetadata>, Error> {
        let at = unix(now);
        let fetched = {
            let mut cache = self.metadata.lock().await;
            self.refresh_metadata(http, at, &mut cache).await?
        };
        let mut keys = self.keys.lock().await;
        self.fetch_keys(http, &fetched.jwks_uri, at, &mut keys)
            .await?;
        Ok(fetched)
    }

    /// Fetches discovery into `cache`. The outcome is recorded only once the
    /// fetch returns, so a dropped request records nothing.
    async fn refresh_metadata(
        &self,
        http: &dyn HttpTransport,
        now: i64,
        cache: &mut MetadataCache,
    ) -> Result<Arc<ProviderMetadata>, Error> {
        match self.fetch_metadata(http).await {
            Ok(fetched) => {
                let fetched = Arc::new(fetched);
                cache.entry = Some(Cached {
                    fetched_at: now,
                    value: Arc::clone(&fetched),
                });
                cache.failed_at = None;
                Ok(fetched)
            }
            Err(error) => {
                cache.failed_at = Some(now);
                Err(error)
            }
        }
    }

    /// The scopes a sign-in asks for: `openid profile email`, `groups` when
    /// the provider lists it, then the extra scopes.
    pub fn scopes(&self, metadata: &ProviderMetadata) -> Vec<String> {
        let mut scopes: Vec<String> = BASE_SCOPES.iter().map(|s| (*s).to_string()).collect();
        if metadata.supports_scope(GROUPS_SCOPE) {
            scopes.push(GROUPS_SCOPE.to_string());
        }
        scopes.extend(self.extra_scopes.iter().cloned());
        scopes
    }

    /// This client with the callback address of one sign-in.
    fn client(&self, redirect_uri: &str) -> Result<ClientConfig, Error> {
        ClientConfig::confidential(&self.client_id, self.client_secret.clone(), redirect_uri)
    }

    /// Starts a sign-in: the authorization code request with PKCE S256,
    /// `state` and `nonce`. The provider returns the browser to
    /// `redirect_uri`.
    pub async fn start_sign_in(
        &self,
        http: &dyn HttpTransport,
        redirect_uri: &str,
        options: SignInOptions,
        random: &dyn RandomSource,
        now: SystemTime,
    ) -> Result<SignInStart, Error> {
        let client = self.client(redirect_uri)?;
        let metadata = self.metadata(http, now).await?;
        let nonce = Secret::new(crate::pkce::random_urlsafe(random, NONCE_RANDOM_BYTES)?);
        let max_age = options.max_age.map(|age| age.to_string());
        let mut extra: Vec<(&str, &str)> = vec![("nonce", nonce.expose())];
        if let Some(prompt) = options.prompt {
            extra.push(("prompt", prompt.as_str()));
        }
        if let Some(max_age) = max_age.as_deref() {
            extra.push(("max_age", max_age));
        }
        let start = client::authorization_url(
            &metadata.authorization_server(),
            &client,
            &self.scopes(&metadata),
            &extra,
            random,
        )?;
        Ok(SignInStart {
            url: start.url,
            pending: PendingSignIn {
                state: start.state,
                nonce,
                code_verifier: start.code_verifier,
                redirect_uri: client.redirect_uri().clone(),
                max_age: options.max_age,
                min_auth_time: options.min_auth_time,
            },
        })
    }

    /// Completes a sign-in from the callback's query parameters: checks the
    /// response, exchanges the code, verifies the ID token and, when it lacks
    /// something in `needs`, asks UserInfo.
    pub async fn finish_sign_in(
        &self,
        http: &dyn HttpTransport,
        callback: &[(String, String)],
        pending: &PendingSignIn,
        needs: IdentityNeeds,
        now: SystemTime,
    ) -> Result<SignIn, Error> {
        let client = self.client(pending.redirect_uri.as_str())?;
        let metadata = self.metadata(http, now).await?;
        let server = metadata.authorization_server();
        let code = client::read_callback(&server, callback, &pending.state)?;
        let mut tokens =
            client::exchange_code(http, &server, &client, &code, &pending.code_verifier).await?;
        let id_token = tokens
            .take_extra_string("id_token")
            .ok_or(Error::TokenResponseInvalid)?;
        let claims = self
            .verify_id_token(
                http,
                id_token.expose(),
                &IdTokenExpectations {
                    nonce: &pending.nonce,
                    access_token: Some(&tokens.access_token),
                    max_age: pending.max_age,
                    min_auth_time: pending.min_auth_time,
                },
                now,
            )
            .await?;

        let mut identity = VerifiedIdentity::from_id_token(claims, &self.groups_claim);
        if needs.lacking_in(&identity)
            && let Some(endpoint) = metadata.userinfo_endpoint.as_ref()
        {
            let userinfo = self
                .userinfo(http, endpoint, &tokens.access_token, &identity.subject)
                .await?;
            identity.fill_from(&userinfo, &self.groups_claim);
        }
        Ok(SignIn { identity, id_token })
    }

    /// Verifies an ID token: allowed algorithm, signature against the
    /// provider's keys, issuer, audience, `azp`, expiry, `iat`, `nbf`,
    /// nonce, `at_hash` when present, and `auth_time` when `max_age` or an
    /// earliest sign-in time was asked for.
    pub async fn verify_id_token(
        &self,
        http: &dyn HttpTransport,
        id_token: &str,
        expected: &IdTokenExpectations<'_>,
        now: SystemTime,
    ) -> Result<IdTokenClaims, Error> {
        let metadata = self.metadata(http, now).await?;
        let header = token::read_header(id_token, &metadata.signing_algorithms)?;
        let keys = self
            .keys_for(http, &metadata, header.kid.as_deref(), header.alg, now)
            .await?;
        let claims = token::verify_signature(id_token, &keys, header.alg)?;
        token::check_id_token(
            &header,
            claims,
            &metadata.issuer,
            &self.client_id,
            expected,
            unix(now),
        )
    }

    /// Verifies a back-channel logout token (Back-Channel Logout 1.0
    /// section 2.6). Refusing a repeated `jti` is the caller's: it is
    /// returned with how long to remember it.
    pub async fn verify_logout_token(
        &self,
        http: &dyn HttpTransport,
        logout_token: &str,
        now: SystemTime,
    ) -> Result<BackChannelLogout, Error> {
        let metadata = self.metadata(http, now).await?;
        let header = token::read_header(logout_token, &metadata.signing_algorithms)?;
        let keys = self
            .keys_for(http, &metadata, header.kid.as_deref(), header.alg, now)
            .await?;
        let claims = token::verify_signature(logout_token, &keys, header.alg)?;
        token::check_logout_token(
            &header,
            &claims,
            &metadata.issuer,
            &self.client_id,
            unix(now),
        )
    }

    /// The provider's logout address for RP-initiated logout.
    pub async fn logout_url(
        &self,
        http: &dyn HttpTransport,
        request: &LogoutRequest<'_>,
        now: SystemTime,
    ) -> Result<Url, Error> {
        let metadata = self.metadata(http, now).await?;
        let mut url = metadata
            .end_session_endpoint
            .clone()
            .ok_or(Error::LogoutNotSupported)?;
        let post_logout = request
            .post_logout_redirect_uri
            .map(|raw| parse_client_url(raw, Error::PostLogoutRedirectInvalid))
            .transpose()?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(hint) = request.id_token_hint {
                query.append_pair("id_token_hint", hint.expose());
            }
            query.append_pair("client_id", &self.client_id);
            if let Some(post_logout) = post_logout.as_ref() {
                query.append_pair("post_logout_redirect_uri", post_logout.as_str());
            }
            if let Some(state) = request.state {
                query.append_pair("state", state);
            }
        }
        Ok(url)
    }

    async fn fetch_metadata(&self, http: &dyn HttpTransport) -> Result<ProviderMetadata, Error> {
        let url = metadata::discovery_url(&self.issuer)?;
        let response = get(http, &url, Endpoint::Discovery, DISCOVERY_LIMIT, None).await?;
        if response.status != 200 {
            return Err(Error::ProviderHttpStatus {
                endpoint: Endpoint::Discovery,
                status: response.status,
            });
        }
        metadata::parse_metadata(&self.issuer, &response.json_object(Endpoint::Discovery)?)
    }

    /// Fetches the key set into `cache`. The attempt is recorded only once
    /// the fetch returns, with keys or an error, so a dropped request does
    /// not hold off the next refresh. A failure never replaces held keys.
    async fn fetch_keys(
        &self,
        http: &dyn HttpTransport,
        jwks_uri: &Url,
        now: i64,
        cache: &mut KeyCache,
    ) -> Result<Arc<KeySet>, Error> {
        let fetched = self.download_keys(http, jwks_uri).await;
        cache.last_fetch = Some(now);
        match fetched {
            Ok(set) => {
                let set = Arc::new(set);
                cache.set = Some(Cached {
                    fetched_at: now,
                    value: (jwks_uri.clone(), Arc::clone(&set)),
                });
                cache.failed_at = None;
                Ok(set)
            }
            Err(error) => {
                cache.failed_at = Some(now);
                Err(error)
            }
        }
    }

    async fn download_keys(
        &self,
        http: &dyn HttpTransport,
        jwks_uri: &Url,
    ) -> Result<KeySet, Error> {
        let response = get(http, jwks_uri, Endpoint::Jwks, JWKS_LIMIT, None).await?;
        if response.status != 200 {
            return Err(Error::ProviderHttpStatus {
                endpoint: Endpoint::Jwks,
                status: response.status,
            });
        }
        KeySet::parse(&response.body)
    }

    /// The keys a token may be checked against. A set past its lifetime is
    /// refetched; while that fails it is still used, up to
    /// `JWKS_MAX_STALE_SECS` after its fetch. An unknown key fetches the
    /// set again at most once per `JWKS_MIN_REFRESH_SECS`, so a stream of
    /// bad tokens cannot hammer the provider. Concurrent callers share one
    /// fetch.
    async fn keys_for(
        &self,
        http: &dyn HttpTransport,
        metadata: &ProviderMetadata,
        kid: Option<&str>,
        alg: SigningAlgorithm,
        now: SystemTime,
    ) -> Result<Vec<DecodingKey>, Error> {
        let now = unix(now);
        let jwks_uri = &metadata.jwks_uri;
        let mut cache = self.keys.lock().await;
        let current = match cache.held(jwks_uri, now, JWKS_TTL_SECS) {
            Some(set) => set,
            None => {
                let stale = cache.held(jwks_uri, now, JWKS_MAX_STALE_SECS);
                if backing_off(cache.failed_at, now) {
                    stale.ok_or(Error::ProviderUnavailable {
                        endpoint: Endpoint::Jwks,
                    })?
                } else {
                    match self.fetch_keys(http, jwks_uri, now, &mut cache).await {
                        Ok(set) => set,
                        Err(error) => stale.ok_or(error)?,
                    }
                }
            }
        };
        let candidates = current.candidates(kid, alg);
        if !candidates.is_empty() {
            return Ok(candidates);
        }
        let may_refresh = cache
            .last_fetch
            .is_none_or(|last| now < last || now - last >= JWKS_MIN_REFRESH_SECS);
        if !may_refresh {
            return Err(Error::KeyUnknown);
        }
        if backing_off(cache.failed_at, now) {
            return Err(Error::ProviderUnavailable {
                endpoint: Endpoint::Jwks,
            });
        }
        let refreshed = self.fetch_keys(http, jwks_uri, now, &mut cache).await?;
        let candidates = refreshed.candidates(kid, alg);
        if candidates.is_empty() {
            return Err(Error::KeyUnknown);
        }
        Ok(candidates)
    }

    async fn userinfo(
        &self,
        http: &dyn HttpTransport,
        endpoint: &Url,
        access_token: &Secret,
        subject: &str,
    ) -> Result<token::Object, Error> {
        let response = get(
            http,
            endpoint,
            Endpoint::UserInfo,
            USERINFO_LIMIT,
            Some(access_token),
        )
        .await?;
        if response.status != 200 {
            return Err(Error::ProviderHttpStatus {
                endpoint: Endpoint::UserInfo,
                status: response.status,
            });
        }
        if response.content_type_is("application/jwt") {
            return Err(Error::UserInfoFormatUnsupported);
        }
        let claims = response.json_object(Endpoint::UserInfo)?;
        // OpenID Connect Core 5.3.2: the sub must match exactly, or the
        // answer must not be used.
        match claims.get("sub") {
            Some(serde_json::Value::String(sub)) if sub == subject => Ok(claims),
            _ => Err(Error::UserInfoSubjectMismatch),
        }
    }
}

fn unix(now: SystemTime) -> i64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
    })
}
