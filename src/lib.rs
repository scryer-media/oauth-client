//! OAuth 2 and OpenID Connect, the client's half: PKCE, the authorization
//! code client, app linking for a public client (server metadata, dynamic
//! registration, rotating refresh tokens, revocation), and sign-in with an
//! OpenID Connect provider (discovery, keys, ID token and logout token
//! checks, UserInfo, the groups claim).
//!
//! Two more parts are behind cargo features: `passkey` (WebAuthn registration
//! and sign-in) and `otp` (time-based one-time codes and recovery codes).
//!
//! The crate returns verified facts. It decides nothing about sessions or who
//! may sign in, keeps no sign-in state, reads no clock, and opens no
//! connection: every request goes through the caller's `HttpTransport`.
//! Secrets and tokens never appear in errors or `Debug` output.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod client;
mod document;
pub mod error;
pub mod http;
pub mod linking;
pub mod oidc;
#[cfg(feature = "otp")]
pub mod otp;
#[cfg(feature = "passkey")]
pub mod passkey;
pub mod pkce;
pub mod secret;

pub use error::{Endpoint, Error, ProviderErrorCode, Reason, RegistrationErrorCode};
pub use http::{HttpRequest, HttpResponse, HttpTransport, RequestBody, TransportError};
pub use pkce::{OsRandom, RandomSource, RandomUnavailable};
pub use secret::Secret;
