//! OpenID Connect sign-in on top of the authorization code client.

pub mod claims;
pub mod keys;
pub mod metadata;
pub mod provider;
pub mod token;

pub use claims::VerifiedIdentity;
pub use provider::{
    GroupsUse, IdentityNeeds, LogoutRequest, OidcProvider, PendingSignIn, ProfileUse, Prompt,
    ProviderSettings, SignIn, SignInOptions, SignInStart,
};
