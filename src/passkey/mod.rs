//! Passkeys (WebAuthn), the relying party's half: registration, sign-in for a
//! known account and sign-in with a discoverable credential. ES256 keys, `none`
//! attestation, user verification always required.
//!
//! The caller stores the state between start and finish and decides how long it
//! lives, and stores each `Passkey` after registration and after every sign-in.

mod authentication;
mod bounds;
mod credential;
mod encoding;
pub mod error;
mod options;
mod registration;
mod relying_party;
#[cfg(test)]
mod tests;

pub use authentication::{
    AuthenticatorAssertionResponseRaw, DiscoverableAuthentication, DiscoverableKey,
    PasskeyAuthentication, PublicKeyCredential,
};
pub use credential::{
    AuthenticationResult, MAX_STORED_PASSKEY_DEPTH, MAX_STORED_PASSKEY_LEN, Passkey,
    StoredPasskeyError, StoredPasskeyFault, StoredPasskeyField,
};
pub use encoding::{Base64UrlSafeData, MAX_CLIENT_DATA_JSON_DEPTH, MAX_CLIENT_DATA_JSON_LEN};
pub use error::{AttestationFormat, RelyingPartyProblem, WebauthnError, WebauthnResult};
pub use options::{
    AuthenticationExtensionsClientInputs, CredentialCreationOptions, CredentialProtectionInput,
    CredentialProtectionPolicy, CredentialRequestOptions, PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions,
};
pub use registration::{
    AuthenticatorAttestationResponseRaw, PasskeyRegistration, RegisterPublicKeyCredential,
};
pub use relying_party::{Webauthn, WebauthnBuilder};

pub mod prelude {
    pub use super::{
        DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
        PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    };
}
